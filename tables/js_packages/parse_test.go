package js_packages

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // builds a sha1 integrity record
	"crypto/sha256"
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

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// sri builds an integrity record of the given algorithm over a seed.
func sri(algorithm, seed string) string {
	switch algorithm {
	case "sha1":
		sum := sha1.Sum([]byte(seed)) //nolint:gosec // a fixture
		return "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	case "sha256":
		sum := sha256.Sum256([]byte(seed))
		return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	case "sha384":
		sum := sha512.Sum384([]byte(seed))
		return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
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

// patchedColumn is each entry's Patched, in the order briefs lists them.
func patchedColumn(result parseResult) []string {
	var out []string
	for _, entry := range result.Entries {
		out = append(out, entry.Patched)
	}
	return out
}

func briefs(result parseResult) []string {
	var out []string
	for _, entry := range result.Entries {
		out = append(out, brief(entry))
	}
	return out
}

// parseNPMPatched reads an npm lockfile body written as version 4 as npm 12's hidden lockfile,
// at version 3, where npm writes the same patch records, so the record checks are tested there.
func parseNPMPatched(data []byte) parseResult {
	return parseNPMHidden(bytes.Replace(data, []byte(`"lockfileVersion": 4`), []byte(`"lockfileVersion": 3`), 1))
}

// unmodeled reports whether a result is js_lockfile_form_unmodeled, not malformed, with nothing
// listed.
func unmodeled(result parseResult) bool {
	return result.FormUnmodeled && !result.Malformed && len(result.Entries) == 0
}

func clean(t *testing.T, result parseResult) {
	t.Helper()
	if result.Malformed || result.Unsupported || result.Dropped != 0 || result.DroppedValues != 0 ||
		result.Truncated || result.CommentLines != 0 || result.FormUnmodeled || result.Undecided {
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
			  "node_modules/tool": {"resolved": "tools/tool", "link": true},
			  "tools/tool": {"version": "0.1.0", "dev": true}`,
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
	// npm writes a link as `{resolved, link}` and nothing else (metaFromNode in arborist's
	// shrinkwrap.js at v12.2.3), so a link with a flag, or without `resolved`, is not modeled.
	for name, link := range map[string]string{
		"a flag":      `{"resolved": "../opt", "link": true, "dev": true}`,
		"no resolved": `{"link": true}`,
	} {
		result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"optionalDependencies": {"opt": "file:../opt"}},
		  "node_modules/opt": ` + link + `,
		  "../opt": {"name": "opt", "version": "1.0.0", "optional": true}}}`))
		if !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("a link with %s: %+v, want not modeled at line 2", name, result)
		}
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

// TestParseNPMEntryOfAnotherTypeIsNotModeled: npm writes each entry as an object and its flags as
// true, so an entry under node_modules that is not an object, or has a field of a type npm does
// not write, makes the file not modeled at its line.
func TestParseNPMEntryOfAnotherTypeIsNotModeled(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"name": "app", "workspaces": ["packages/lib"]},
	  "packages/lib": {"name": "lib", "version": "1.0.0", "dependencies": {"a": "^2.0.0"}},
	  "node_modules/lib": {"resolved": "packages/lib", "link": true},
	  "packages/lib/node_modules/a": {"version": "2.0.0", "dev": "yes"},
	  "node_modules/a": {"version": "1.0.0"},
	  "node_modules/b": ["b", "1.0.0"],
	  "node_modules/c": {"version": "1.0.0"}}}`
	if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 5 {
		t.Errorf("a flag of another type: %+v, want not modeled at line 5", result)
	}
	array := strings.Replace(data, `"dev": "yes"`, `"dev": true`, 1)
	if result := parseNPM([]byte(array)); !unmodeled(result) || result.ErrorLine != 7 {
		t.Errorf("an entry that is an array: %+v, want not modeled at line 7", result)
	}
}

func TestParseNPMMalformedAndUnsupported(t *testing.T) {
	for name, data := range map[string]string{
		"truncated": `{"lockfileVersion": 3, "packages": {`,
		"null":      `null`,
		"empty":     ``,
		"binary":    "\x00\x01\xff",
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
	for _, version := range []string{"5", "-1", "99"} {
		if result := parseNPM([]byte(`{"lockfileVersion": ` + version + `}`)); !result.Unsupported {
			t.Errorf("lockfileVersion %s: %+v, want unsupported", version, result)
		}
	}
}

// TestParseNPMVersion4ReadsAsVersion3: npm 12 writes version 4 as the version 3 layout with
// `patched`, `packageExtensionsApplied`, `npmExtensionApplied` and the root's extension hashes
// added, and none of them changes a row. npm 12 writes a regular lockfile with a patch record only
// at version 4, so a version 3 one with a record is not modeled at the record's line.
func TestParseNPMVersion4ReadsAsVersion3(t *testing.T) {
	lock := func(version string) string {
		return `{"lockfileVersion": ` + version + `, "requires": true, "packages": {
		  "": {"name": "app", "packageExtensionsHash": "sha512-AAAA", "npmExtensionHash": "sha512-BBBB",
		    "dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "^2.0.0"}},
		  "node_modules/a": {"version": "1.0.0",
		    "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `",
		    "patched": {"path": "patches/a@1.0.0.patch", "integrity": "sha512-DDDD"}},
		  "node_modules/b": {"version": "2.0.0", "dev": true,
		    "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz", "integrity": "` + integrityB + `",
		    "dependencies": {"c": "*"},
		    "packageExtensionsApplied": {"selector": "b", "dependencies": ["c"]},
		    "npmExtensionApplied": {"hash": "sha512-FFFF"}},
		  "node_modules/c": {"version": "3.0.0", "dev": true,
		    "resolved": "https://registry.npmjs.org/c/-/c-3.0.0.tgz", "integrity": "` + integrityC + `"}}}`
	}
	record := `,
		    "patched": {"path": "patches/a@1.0.0.patch", "integrity": "sha512-DDDD"}`
	version3 := parseNPM([]byte(strings.Replace(lock("3"), record, "", 1)))
	version4 := parseNPM([]byte(lock("4")))
	clean(t, version4)
	if patched := parseNPM([]byte(lock("3"))); !unmodeled(patched) || patched.ErrorLine != 6 {
		t.Errorf("version 3 with a patch record: %+v, want not modeled at line 6", patched)
	}
	if got, want := briefs(version4), briefs(version3); !reflect.DeepEqual(got, want) || len(got) != 3 {
		t.Errorf("version 4 entries = %q, want the version 3 entries %q", got, want)
	}
	for _, entry := range version4.Entries {
		if entry.LockfileVersion != "4" {
			t.Errorf("%s: lockfile version %q, want 4", brief(entry), entry.LockfileVersion)
		}
	}
}

// npmPatchedAlias is the package-lock.json npm 12.2.3 writes for a project that depends on
// is-number@7.0.0 and has `alternate: npm:is-number@7.0.0` as a dev dependency, with only
// `alternate` in patchedDependencies: two copies of one registry tarball, one of them patched.
const npmPatchedAlias = `{
  "lockfileVersion": 4,
  "requires": true,
  "packages": {
    "": {
      "name": "patch-probe",
      "version": "1.0.0",
      "dependencies": {
        "is-number": "7.0.0"
      },
      "devDependencies": {
        "alternate": "npm:is-number@7.0.0"
      }
    },
    "node_modules/alternate": {
      "name": "is-number",
      "version": "7.0.0",
      "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
      "integrity": "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==",
      "dev": true,
      "license": "MIT",
      "engines": {
        "node": ">=0.12.0"
      },
      "patched": {
        "integrity": "sha512-auJJ8teNfOniQlMh++4bhNLWX5S2YF28fwKxXqU3/UVNow45kLKmYBMS/8M4gS/8uzhyd7DJdslalMN87xsTyg==",
        "path": "patches/alternate.patch"
      }
    },
    "node_modules/is-number": {
      "version": "7.0.0",
      "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
      "integrity": "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==",
      "license": "MIT",
      "engines": {
        "node": ">=0.12.0"
      }
    }
  }
}`

// TestParseNPMPatchedCopyIsItsOwnRow: a copy npm patched and an unpatched copy of the same
// registry tarball are two rows, because the patch record's integrity is part of the key, as it is
// of arborist's linked store key. Copies with one patch are one row. A patch integrity that fails
// its check keys by its digest and is not counted, since it is never reported, and a `patched`
// value that is not an object is an entry npm does not write.
func TestParseNPMPatchedCopyIsItsOwnRow(t *testing.T) {
	const (
		plain   = "is-number@7.0.0 direct_root/prod remote registry.npmjs.org ++"
		patched = "is-number@7.0.0 direct_root/dev remote registry.npmjs.org ++"
		digest  = "sha512-auJJ8teNfOniQlMh++4bhNLWX5S2YF28fwKxXqU3/UVNow45kLKmYBMS/8M4gS/8uzhyd7DJdslalMN87xsTyg=="
	)
	// alsoPatched gives the unpatched copy the patch record value.
	alsoPatched := func(value string) string {
		return strings.Replace(npmPatchedAlias, `"license": "MIT",
      "engines": {
        "node": ">=0.12.0"
      }
    }
  }`, `"license": "MIT", "patched": `+value+`}}`, 1)
	}
	withPatch := func(lock, value string) string {
		return strings.Replace(lock, `{
        "integrity": "`+digest+`",
        "path": "patches/alternate.patch"
      }`, value, 1)
	}
	cases := []struct {
		name, lock string
		want       []string
		dropped    int
	}{
		{"as npm writes it", npmPatchedAlias, []string{patched, plain}, 0},
		{"both patched alike", alsoPatched(`{"integrity": "` + digest + `", "path": "p"}`),
			[]string{plain}, 0},
		{"both patched apart", alsoPatched(`{"integrity": "` + integrityA + `", "path": "p"}`),
			[]string{patched, plain}, 0},
		{"invalid patch integrity", withPatch(npmPatchedAlias, `{"integrity": "sha512-DDDD"}`),
			[]string{patched, plain}, 0},
		{"same invalid patch integrity", withPatch(alsoPatched(`{"integrity": "sha512-DDDD"}`),
			`{"integrity": "sha512-DDDD"}`), []string{plain}, 0},
		{"no patch integrity", withPatch(npmPatchedAlias, `{"path": "p"}`),
			[]string{patched, plain}, 0},
		// arborist interpolates the integrity into its store key, so an absent one keys as the
		// string "undefined" and apart from an empty string.
		{"absent and empty integrity", withPatch(alsoPatched(`{"path": "p"}`), `{"integrity": ""}`),
			[]string{patched, plain}, 0},
		{"absent and undefined integrity", withPatch(alsoPatched(`{"path": "p"}`),
			`{"integrity": "undefined"}`), []string{plain}, 0},
		// npm's JSON.parse matches a key's case.
		{"uppercase key", strings.Replace(npmPatchedAlias, `"patched": {`, `"PATCHED": {`, 1),
			[]string{plain}, 0},
		{"uppercase integrity", withPatch(alsoPatched(`{"integrity": "sha512-DDDD"}`),
			`{"INTEGRITY": "sha512-DDDD"}`), []string{patched, plain}, 0},
		// arborist keys its store by the integrity alone, so a record whose path it would refuse
		// is the same patch as one it would read.
		{"one integrity, a refused path", alsoPatched(`{"integrity": "` + digest + `", "path": "./"}`),
			[]string{plain}, 0},
		{"one integrity, no path", alsoPatched(`{"integrity": "` + digest + `"}`), []string{plain}, 0},
	}
	for _, testCase := range cases {
		result := parseNPM([]byte(testCase.lock))
		if result.Malformed || result.DroppedValues != 0 || result.Dropped != testCase.dropped {
			t.Errorf("%s: result = %+v, want %d dropped and no value dropped", testCase.name, result,
				testCase.dropped)
		}
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", testCase.name, got, testCase.want)
		}
	}
	// npm writes a record only for a patched package, as an object whose `path` and `integrity`
	// are strings, and each key once, so any other record is not modeled at its line.
	for name, record := range map[string]string{
		"null patch":                        `null`,
		"string patch":                      `"p"`,
		"integrity not a string":            `{"integrity": 1}`,
		"null integrity":                    `{"integrity": null, "path": "p"}`,
		"repeated integrity":                `{"integrity": "sha512-CCCC", "integrity": "sha512-DDDD"}`,
		"repeated patched, last a record":   `"p", "patched": {"integrity": "` + digest + `"}`,
		"repeated patched, both records":    `{"path": "p"}, "patched": {"path": "p"}`,
		"repeated patched, last null":       `{"path": "p"}, "patched": null`,
		"a path of another type, in a pair": `{"integrity": "` + digest + `", "path": 5}`,
	} {
		if result := parseNPM([]byte(withPatch(npmPatchedAlias, record))); !unmodeled(result) || result.ErrorLine != 25 {
			t.Errorf("%s: %+v, want not modeled at line 25", name, result)
		}
	}
	// npm writes the same records in the hidden lockfile, at version 3 and without the project
	// entry.
	hidden := `{"lockfileVersion": 3, "requires": true, "packages": {` +
		npmPatchedAlias[strings.Index(npmPatchedAlias, `"node_modules/alternate"`):]
	result := parseNPMHidden([]byte(hidden))
	clean(t, result)
	if got, want := briefs(result), []string{
		"is-number@7.0.0 -/dev remote registry.npmjs.org ++",
		"is-number@7.0.0 -/prod remote registry.npmjs.org ++",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("hidden lockfile entries = %q, want %q", got, want)
	}
}

// TestNPMPatchRecordMustBeApplicable: no npm file says a patch record was applied, so a record
// reads NULL whether or not arborist could apply it. npm writes a record as an object, and none on
// a link, so a record of another type, or a path that is not a string, is not modeled.
func TestNPMPatchRecordMustBeApplicable(t *testing.T) {
	for record, want := range map[string]string{
		`{"integrity": "` + integrityA + `", "path": "p.patch"}`: "",
		`{}`:                                  "",
		`{"path": "p.patch"}`:                 "",
		`{"integrity": "` + integrityA + `"}`: "",
		`{"integrity": "` + integrityA + `", "path": ""}`: "",
		`{"integrity": "sha512-DDDD", "path": "p.patch"}`: "",
		// arborist compares the file's sha512 SRI with the record as a string.
		`{"integrity": "` + sri("sha1", "a") + `", "path": "p.patch"}`:              "",
		`{"integrity": "` + integrityA + ` ` + integrityB + `", "path": "p.patch"}`: "",
		`{"integrity": "` + integrityA + `?opt", "path": "p.patch"}`:                "",
		`{"integrity": "` + integrityA + `", "path": 5}`:                            "unmodeled",
		`false`: "unmodeled",
		`""`:    "unmodeled",
		`0`:     "unmodeled",
		`-0.0`:  "unmodeled",
		`true`:  "unmodeled",
		`1`:     "unmodeled",
	} {
		result := parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`))
		switch got := patchedColumn(result); {
		case want == "unmodeled":
			if !unmodeled(result) || result.ErrorLine != 1 {
				t.Errorf("%s: %+v, want not modeled at line 1", record, result)
			}
		case !reflect.DeepEqual(got, []string{want}):
			t.Errorf("%s: patched = %q, want %q", record, got, want)
		}
	}
	link := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:vendor/a"}},
	  "node_modules/a": {"resolved": "vendor/a", "link": true, "patched": true},
	  "vendor/a": {"name": "a", "version": "1.0.0"}}}`))
	if !unmodeled(link) || link.ErrorLine != 2 {
		t.Errorf("a link with patched true: %+v, want not modeled at line 2", link)
	}
}

// TestParseNPMMembersAreExactAndOnce: npm reads a lockfile with JSON.parse, which matches a key
// exactly, so a member in another case is not read, in a `packages` entry, the hidden lockfile,
// the project entry and a version 1 `dependencies` entry. npm writes each key once, so a repeated
// key, at any level, makes the file not modeled at its line.
func TestParseNPMMembersAreExactAndOnce(t *testing.T) {
	registry := `"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"`
	packages := `"node_modules/a": {` + registry + `, "version": "1.0.0", "VERSION": "2.0.0",
	    "integrity": "` + integrityA + `", "Integrity": "` + integrityB + `", "DEV": true, "Link": true},
	  "node_modules/b": {"version": "1.0.0", "dev": true},
	  "node_modules/d": {"version": "1.0.0", "hasInstallScript": true}`
	want := []string{"a@1.0.0 indirect/prod remote registry.npmjs.org ++", "b@1.0.0 indirect/dev - - -",
		"d@1.0.0 indirect/prod - - -"}
	lock := `{"lockfileVersion": 3, "packages": {
	  "": {"name": "app", "dependencies": {"e": "1.0.0"}},
	  ` + packages + `}}`
	result := parseNPM([]byte(lock))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("package-lock.json: entries = %q, want %q", got, want)
	}
	for _, entry := range result.Entries {
		if entry.Name == "d" && entry.InstallScript != installScriptYes {
			t.Errorf("d: install script %q, want %q", entry.InstallScript, installScriptYes)
		}
	}
	hidden := parseNPMHidden([]byte(`{"lockfileVersion": 3, "packages": {` + packages + `}}`))
	for index := range want {
		want[index] = strings.Replace(want[index], "indirect/", "-/", 1)
	}
	clean(t, hidden)
	if got := briefs(hidden); !reflect.DeepEqual(got, want) {
		t.Errorf("hidden lockfile: entries = %q, want %q", got, want)
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"a": "1.0.0"}, "WORKSPACES": ["a"]},
	  "node_modules/a": {"version": "1.0.0"}}}`)); result.Malformed ||
		!reflect.DeepEqual(briefs(result), []string{"a@1.0.0 direct_root/prod - - -"}) {
		t.Errorf("project entry: %+v, want a listed as direct_root", result)
	}
	version1 := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": {
	  "a": {"version": "1.0.0", "Version": "2.0.0", "dev": true,
	    "dependencies": {"b": {"version": "1.0.0"}}}}}`))
	clean(t, version1)
	if got, want := briefs(version1), []string{"a@1.0.0 -/dev - - -", "b@1.0.0 -/prod - - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("version 1: entries = %q, want %q", got, want)
	}
	for name, data := range map[string]string{
		"a field":            "{\"lockfileVersion\": 3, \"packages\": {\n\"node_modules/b\": {\"version\": \"1.0.0\", \"version\": \"2.0.0\"}}}",
		"the project entry":  "{\"lockfileVersion\": 4, \"packages\": {\"\": {\"name\": \"app\"},\n\"\": {\"name\": \"app\"}}}",
		"a package key":      "{\"lockfileVersion\": 3, \"packages\": {\"node_modules/b\": {\"version\": \"2.0.0\"},\n\"node_modules/b\": {\"version\": \"3.0.0\"}}}",
		"a version 1 field":  "{\"lockfileVersion\": 1, \"dependencies\": {\n\"a\": {\"version\": \"1.0.0\", \"dev\": true, \"dev\": true}}}",
		"a version 1 name":   "{\"lockfileVersion\": 1, \"dependencies\": {\"a\": {\"version\": \"1.0.0\"},\n\"a\": {\"version\": \"2.0.0\"}}}",
		"a top-level member": "{\"lockfileVersion\": 3, \"packages\": {},\n\"packages\": {\"node_modules/b\": {\"version\": \"1.0.0\"}}}",
	} {
		if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("a repeated key, %s: %+v, want not modeled at line 2", name, result)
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
		"  tok@1.0.0-glpat-" + strings.Repeat("x", 24) + ":\n    resolution: {integrity: " + integrityA + "}\n" +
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

"alias@npm:real@^1.0.0":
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
		"typescript@5.3.3 direct_root/- remote - -",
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
// TestParseYarnBerryExplicitKeyBlankLine: js-yaml reads blank and comment lines between a long
// header's `? header` line and its `:` line as separation.
func TestParseYarnBerryExplicitKeyBlankLine(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n\n# note\n:\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 -/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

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
		// An explicit key in a form the scan does not read, or in a file it does not read as
		// Berry, leaves the file undecided.
		if result := parseYarn([]byte(testCase.data)); !result.Undecided || result.Malformed ||
			result.ErrorLine != testCase.line || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want undecided at line %d", name, result, testCase.line)
		}
	}
}

// TestParseYarnBerryNestedFieldLineWithoutColon: under a field other than `dependencies`, Berry
// writes only nested `key: value` and `key:` lines, and js-yaml 3.14.1 and 4.1.0 refuse a line
// with no colon beside a mapping entry, so such a line makes the file unmodeled with nothing
// listed, while the nested mappings Berry writes are read.
func TestParseYarnBerryNestedFieldLineWithoutColon(t *testing.T) {
	head := "__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for name, testCase := range map[string]struct {
		body string
		line int
	}{
		"plain line in a mapping":     {"  peerDependencies:\n    react: \"*\"\n    notamapping\n", 9},
		"plain line in a meta map":    {"  peerDependenciesMeta:\n    react:\n      optional: true\n      notamapping\n", 10},
		"sequence item in a mapping":  {"  peerDependencies:\n    react: \"*\"\n    - item\n", 9},
		"value on the next line":      {"  languageName:\n    node\n    bad: 1\n", 8},
		"quoted value on a next line": {"  languageName:\n    \"quoted\"\n    \"second\"\n", 8},
		"sequence under bin":          {"  bin:\n    - a\n    - b\n", 8},
		"mapping item under a field":  {"  extra:\n    - a: 1\n", 8},
		"mapping items under bin":     {"  bin:\n    - a: bin/a\n    - b: bin/b\n", 8},
	} {
		result := parseYarn([]byte(head + testCase.body))
		if !result.FormUnmodeled || result.Malformed || result.ErrorLine != testCase.line ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, testCase.line)
		}
	}
	// js-yaml reads a sequence of mappings under a `__metadata` key too, and refuses a bad
	// escape in an item's value.
	if result := parseYarn([]byte("__metadata:\n  version: 8\n  extra:\n    - a: 1\n")); !unmodeled(result) ||
		result.ErrorLine != 4 {
		t.Errorf("metadata mapping item: %+v, want unmodeled at line 4", result)
	}
	if result := parseYarn([]byte(head + "  extra:\n    - a: \"\\z\"\n")); !result.Malformed ||
		result.ErrorLine != 8 {
		t.Errorf("bad escape in a mapping item: %+v, want malformed at line 8", result)
	}
	// js-yaml reads a quoted item holding `: `, a quoted key, a flow collection nested on its own
	// line, a sequence under `dependencies`, and a sequence at its key's column, so each is
	// unmodeled, while a plain item value holding `: ` stays refused.
	for name, body := range map[string]string{
		"quoted key item":           "  extra:\n    - \"a: b\": 1\n",
		"quoted scalar item":        "  extra:\n    - \"a: b: c\"\n",
		"flow mapping item":         "  extra:\n    - {a: 1, b: 2}\n",
		"next-line flow mapping":    "  extra:\n    {a: 1}\n",
		"next-line flow sequence":   "  extra:\n    [a: 1]\n",
		"next-line dependency flow": "  dependencies:\n    {b: \"npm:1.0.0\"}\n",
		"dependency sequence":       "  dependencies:\n    - a\n",
		"indentless scalar item":    "  extra:\n  - a\n",
		"indentless mapping item":   "  extra:\n  - a: 1\n",
	} {
		if result := parseYarn([]byte(head + body)); !unmodeled(result) || result.ErrorLine != 8 {
			t.Errorf("%s: %+v, want unmodeled at line 8", name, result)
		}
	}
	if result := parseYarn([]byte("__metadata:\n  version: 8\n  extra:\n  - a\n")); !unmodeled(result) ||
		result.ErrorLine != 4 {
		t.Errorf("metadata indentless item: %+v, want unmodeled at line 4", result)
	}
	for name, body := range map[string]string{
		"plain value holding a colon": "  extra:\n    - a: b: c\n",
		"keyless item value":          "  extra:\n    - : a\n",
		"item after a scalar field":   "  languageName: node\n  - a\n",
	} {
		if result := parseYarn([]byte(head + body)); !result.FormUnmodeled || result.ErrorLine != 8 {
			t.Errorf("%s: %+v, want unmodeled at line 8", name, result)
		}
	}
	result := parseYarn([]byte(head + "  peerDependencies:\n    react: \"*\"\n  peerDependenciesMeta:\n" +
		"    react:\n      optional: true\n  bin:\n    foo: bin/foo\n"))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 -/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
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

// TestParseYarnBerryNonStringRangeIsUnmodeled: parseSyml reads a dependency with no value on its
// line as null and a flow collection as an array or a mapping, which Manifest.load skips as no
// string range (Manifest.ts at @yarnpkg/cli/4.9.2), so such a dependency is not read as a
// declaration that changes another package's relationship, and the file is not modeled at its
// line. A quoted empty range is a string and is read.
func TestParseYarnBerryNonStringRangeIsUnmodeled(t *testing.T) {
	file := func(dependency string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n" + dependency + "  linkType: soft\n\n" +
			"\"bar@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"bar@npm:1.0.0\"\n  linkType: hard\n"
	}
	for _, dependency := range []string{"    foo:\n", "    foo: # note\n", "    foo: {a: 1}\n",
		"    foo: [1]\n", "    foo: []\n", "    foo: {}\n", "    bar: \"npm:^1.0.0\"\n    foo: {a: 1}\n"} {
		if got := parseYarn([]byte(file(dependency))); !unmodeled(got) || got.ErrorLine != 8+strings.Count(dependency, "\n")-1 {
			t.Errorf("%q: %+v, want unmodeled at the dependency's line", dependency, got)
		}
	}
	if got := briefs(parseYarn([]byte(file("    foo: \"\"\n")))); !reflect.DeepEqual(got,
		[]string{"bar@1.0.0 indirect/- remote - -"}) {
		t.Errorf("a quoted empty range: entries %q, want bar indirect", got)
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
		"patched@1.0.0 direct_root/- remote - -",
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
		"classic marker v10":     "# yarn lockfile v10\n\nlodash@^4:\n  version \"4.0.0\"\n",
		"classic marker trailed": "# yarn lockfile v1 extra\n\nlodash@^4:\n  version \"4.0.0\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			if result := parseYarn([]byte(data)); !result.FormUnmodeled || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want unmodeled", result)
			}
		})
	}
	// A Berry line at column 0 that does not end with a colon, such as a header cut short, is
	// malformed, and in Classic, which Yarn's writer never writes so, it is unmodeled.
	if result := parseYarn([]byte("__metadata:\n  version: 8\n\nstray\n")); !result.FormUnmodeled ||
		result.ErrorLine != 4 || len(result.Entries) != 0 {
		t.Errorf("berry, stray text: %+v, want unmodeled at line 4", result)
	}
	classicCut := "# yarn lockfile v1\n\nlodash@^4:\n  version \"4.0.0\"\n\n\"left-pad@^1\n  version \"1.0.0\"\n"
	if result := parseYarn([]byte(classicCut)); !result.FormUnmodeled || result.ErrorLine != 6 ||
		len(result.Entries) != 0 {
		t.Errorf("classic, truncated header: %+v, want unmodeled at line 6", result)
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
    "x": ["x@1.0.0", "", {}, ""],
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
		"x@1.0.0 indirect/- remote - -",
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

// TestParseBunAliasForms: Bun's writer writes an alias's package under the alias's key with its
// real name, and its reader refuses an `npm:` identifier, so one is counted rather than listed.
func TestParseBunAliasForms(t *testing.T) {
	data := `{"lockfileVersion": 0, "workspaces": {"": {"dependencies": {"a": "npm:b@^1"}}},
	  "packages": {"a": ["b@1.2.3", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"b@1.2.3 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
	for _, identifier := range []string{"a@npm:b@1.2.3", "a@npm:b@git+https://example.com/b.git"} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "npm:b@^1"}}},
		  "packages": {"a": ["` + identifier + `", "", {}, "` + integrityA + `"]}}`
		result := parseBun([]byte(data))
		if result.Dropped != 1 || len(result.Entries) != 0 || unmodeled(result) || result.Malformed {
			t.Errorf("%s: %q, %+v, want one counted", identifier, briefs(result), result)
		}
	}
}

// TestBunGitTagBunRefuses: Bun's reader refuses a git or GitHub entry without a third element that
// is a tag it takes, a string of at most 256 safe bytes, so such an entry is counted, while the
// entries Bun writes are skipped without a count. Bun's writer writes the tag as a string, so an
// entry without one, or with another type there, is not modeled.
func TestBunGitTagBunRefuses(t *testing.T) {
	lock := func(entry string) string {
		return `{"lockfileVersion": 2, "workspaces": {"": {"dependencies": {"g": "github:o/r"}}}, "packages": {"g": ` + entry + `}}`
	}
	for _, entry := range []string{`["g@github:o/r#abc", {}, "o-r-abc1234"]`, `["g@git+https://example.com/g.git#abc", {}, "abc", ""]`,
		`["g@git+ssh://git@example.com/g.git#abc", {}, "0123456789abcdef0123456789abcdef01234567"]`, `["g@github:o/r#abc", {}, "v1.0_rc.1"]`} {
		result := parseBun([]byte(lock(entry)))
		clean(t, result)
		if len(result.Entries) != 0 {
			t.Errorf("%s: %q, want skipped", entry, briefs(result))
		}
	}
	for _, entry := range []string{`["g@github:o/r#abc", {}, ""]`,
		`["g@github:o/r#abc", {}, "-x"]`, `["g@github:o/r#abc", {}, ".."]`, `["g@github:o/r#abc", {}, "a/b"]`,
		`["g@git+https://example.com/g.git", {}, "` + strings.Repeat("a", 257) + `"]`} {
		result := parseBun([]byte(lock(entry)))
		if result.Dropped != 1 || len(result.Entries) != 0 || unmodeled(result) || result.Malformed {
			t.Errorf("%.80s: %q, %+v, want one counted", entry, briefs(result), result)
		}
	}
	for _, entry := range []string{`["g@github:o/r#abc", {}]`, `["g@github:o/r#abc", {}, 1]`,
		`["g@git+https://example.com/g.git", {}, null]`} {
		if result := parseBun([]byte(lock(entry))); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", entry, result)
		}
	}
}

func TestParseBunRootWorkspaceAndIndirect(t *testing.T) {
	// both is declared by the root and by a member, so the root wins.
	data := `{"lockfileVersion": 1, "workspaces": {
	  "": {"dependencies": {"both": "^1", "root-dep": "^1"}},
	  "packages/lib": {"name": "lib", "dependencies": {"both": "^1", "member-dep": "^1"}}},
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
// not an array of strings, which Bun's writer never writes, makes the file not modeled.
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
		if result := parseBun([]byte(lockfile(unresolved))); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", unresolved, result)
		}
	}
}

// TestBunRowsOfOnePackageMustBeAlike: Bun's reader keeps the first row of each name and
// resolution and reads that row's registry, integrity, dependencies and install-script mark at
// every later path of it, and its writer writes those alike at every path, so rows of one package
// that differ in any of them are not modeled, while rows alike but for `bundled` and
// `optionalPeers`, which the writer writes per path, list one package. A registry version is one
// resolution whatever its build metadata.
func TestBunRowsOfOnePackageMustBeAlike(t *testing.T) {
	lockfile := func(rows string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "^1", "c": "^1"}}},
		  "packages": {` + rows + `}}`
	}
	cRow := `"c": ["c@1.0.0", "", {"dependencies": {"a": "1.0.0"}}, "` + integrityC + `"]`
	for name, rows := range map[string]string{
		"another registry": `"a": ["a@1.0.0", "", {}, "` + integrityA + `"], ` + cRow + `,
		  "c/a": ["a@1.0.0", "https://npm.corp.example.com/", {}, "` + integrityA + `"]`,
		"another integrity": `"a": ["a@1.0.0", "", {}, "` + integrityA + `"], ` + cRow + `,
		  "c/a": ["a@1.0.0", "", {}, "` + integrityB + `"]`,
		"another install-script mark": `"a": ["a@1.0.0", "", {}, "` + integrityA + `"], ` + cRow + `,
		  "c/a": ["a@1.0.0", "", {"hasInstallScript": true}, "` + integrityA + `"]`,
		"a dependency bound nowhere": `"a": ["a@1.0.0", "", {}, "` + integrityA + `"], ` + cRow + `,
		  "c/a": ["a@1.0.0", "", {"dependencies": {"missing": "1.0.0"}}, "` + integrityA + `"]`,
		"a dependency the first row lacks": `"c/a": ["a@1.0.0", "", {"dependencies": {"b": "1.0.0"}}, "` +
			integrityA + `"], "c/b": ["b@1.0.0", "", {}, "` + integrityB + `"], ` + cRow + `,
		  "a": ["a@1.0.0", "", {}, "` + integrityA + `"]`,
		"other build metadata": `"a": ["a@1.0.0+x", "", {}, "` + integrityA + `"], ` + cRow + `,
		  "c/a": ["a@1.0.0+y", "", {}, "` + integrityA + `"]`,
	} {
		if result := parseBun([]byte(lockfile(rows))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	peerGroup := parseBun([]byte(lockfile(`"a": ["a@1.0.0", "", {}, "` + integrityA + `"], ` + cRow + `,
	  "c/a": ["a@1.0.0", "", {"bundled": true}, "` + integrityA + `"],
	  "d/a": ["a@1.0.0", "", {"peerDependencies": {"p": "1"}, "optionalPeers": ["p"]}, "` + integrityA + `"],
	  "e/a": ["a@1.0.0", "", {"peerDependencies": {"p": "1"}}, "` + integrityA + `"]`)))
	if !unmodeled(peerGroup) {
		t.Errorf("rows that differ in a peer group: %q, %+v, want not modeled", briefs(peerGroup), peerGroup)
	}
	alike := parseBun([]byte(lockfile(`"a": ["a@1.0.0", "", {"peerDependencies": {"p": "1"}}, "` + integrityA + `"], ` +
		cRow + `, "c/a": ["a@1.0.0", "", {"peerDependencies": {"p": "1"}, "optionalPeers": ["p"], "bundled": true}, "` +
		integrityA + `"], "d/a": ["a@2.0.0", "", {}, "` + integrityB + `"]`)))
	clean(t, alike)
	want := []string{"a@1.0.0 direct_root/prod remote - ++", "a@2.0.0 indirect/- remote - ++", "c@1.0.0 direct_root/prod remote - ++"}
	if got := briefs(alike); !reflect.DeepEqual(got, want) {
		t.Errorf("rows alike but for bundled and optionalPeers: %q, want %q", got, want)
	}
}

// TestBunRegistryIntegrityFromVersion2: from lockfileVersion 2 Bun's reader refuses a registry
// integrity it does not support, and an empty one beside a URL outside the default registry and
// the scope's configured one, which the file does not record, and its writer writes version 1 for
// such a file, so those entries are not modeled from version 2 and read at version 1.
func TestBunRegistryIntegrityFromVersion2(t *testing.T) {
	lockfile := func(version, registry, integrity string) string {
		return `{"lockfileVersion": ` + version + `, "workspaces": {"": {"dependencies": {"foo": "^1"}}},
		  "packages": {"foo": ["foo@1.0.0", "` + registry + `", {}, "` + integrity + `"]}}`
	}
	const corp = "https://npm.corp.example.com/foo/-/foo-1.0.0.tgz"
	for name, data := range map[string]string{
		"version 2, a URL and no integrity":             lockfile("2", corp, ""),
		"version 3, a URL and no integrity":             lockfile("3", corp, ""),
		"version 2, a URL and an unsupported integrity": lockfile("2", corp, "md5-AAAA"),
		"version 2, an unsupported integrity":           lockfile("2", "", "md5-AAAA"),
	} {
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	for name, testCase := range map[string]struct{ data, want string }{
		"version 1, a URL and no integrity":       {lockfile("1", corp, ""), "foo@1.0.0 direct_root/prod remote npm.corp.example.com -"},
		"version 2, a URL and an integrity":       {lockfile("2", corp, integrityA), "foo@1.0.0 direct_root/prod remote npm.corp.example.com ++"},
		"version 2, the default and no integrity": {lockfile("2", "", ""), "foo@1.0.0 direct_root/prod remote - -"},
	} {
		result := parseBun([]byte(testCase.data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{testCase.want}) {
			t.Errorf("%s: %q, want %q", name, got, testCase.want)
		}
	}
}

// TestBunPaddedSHA256AndSHA384Digests: Bun's writer writes a SHA-256 or SHA-384 digest in base64
// without padding and then `==`, which its reader takes, so a registry entry with one is listed at
// every version with the digest in its canonical encoding, and a tarball or git entry with one is
// left out cleanly. A digest with other padding, another length or nonzero padding bits is not one
// Bun's writer writes.
func TestBunPaddedSHA256AndSHA384Digests(t *testing.T) {
	bunPadded := func(record string) string { return strings.TrimRight(record, "=") + "==" }
	sha256A, sha384A := sri("sha256", "a"), sri("sha384", "a")
	for _, version := range []string{"1", "2", "3"} {
		data := `{"lockfileVersion": ` + version + `, "workspaces": {"": {"dependencies": {"bar": "^1", "foo": "^1",
		    "gitdep": "github:o/r", "tarball": "https://example.com/t.tgz"}}},
		  "packages": {"bar": ["bar@1.0.0", "", {}, "` + bunPadded(sha384A) + `"],
		    "foo": ["foo@1.0.0", "https://npm.corp.example.com/foo/-/foo-1.0.0.tgz", {}, "` + bunPadded(sha256A) + `"],
		    "gitdep": ["gitdep@github:o/r#abcdef0", {}, "o-r-abcdef0", "` + bunPadded(sha384A) + `"],
		    "tarball": ["tarball@https://example.com/t.tgz", {}, "` + bunPadded(sha256A) + `"]}}`
		result := parseBun([]byte(data))
		clean(t, result)
		want := []string{"bar@1.0.0 direct_root/prod remote - ++", "foo@1.0.0 direct_root/prod remote npm.corp.example.com ++"}
		if got := briefs(result); !reflect.DeepEqual(got, want) || result.Entries[0].Integrity != sha384A ||
			result.Entries[1].Integrity != sha256A {
			t.Errorf("version %s: %q, %+v, want %q with %s and %s", version, got, result, want, sha384A, sha256A)
		}
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	digest := strings.TrimRight(sha256A, "=")
	last := strings.IndexByte(alphabet, digest[len(digest)-1])
	paddingBits := digest[:len(digest)-1] + string(alphabet[last|1])
	for name, integrity := range map[string]string{
		"a SHA-256 digest with three padding characters": bunPadded(sha256A) + "=",
		"a SHA-256 digest with no padding":               strings.TrimRight(sha256A, "="),
		"a SHA-256 digest with nonzero padding bits":     paddingBits + "==",
		"a SHA-256 record with a SHA-384 digest":         "sha256-" + strings.TrimPrefix(bunPadded(sha384A), "sha384-"),
		"a SHA-384 digest with one padding character":    strings.TrimRight(sha384A, "=") + "=",
		"a SHA-1 digest with two padding characters":     bunPadded(sri("sha1", "a")),
		"a SHA-512 digest with three padding characters": bunPadded(integrityA) + "=",
		"a SHA-384 digest with padding and a line break": bunPadded(sha384A) + "\\n",
		"a SHA-256 digest with padding and an option":    bunPadded(sha256A) + "?x",
	} {
		registry := `{"lockfileVersion": 2, "workspaces": {"": {}}, "packages": {
		  "a": ["a@1.0.0", "", {}, "` + integrity + `"]}}`
		if result := parseBun([]byte(registry)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
		tarball := `{"lockfileVersion": 2, "workspaces": {"": {}}, "packages": {
		  "a": ["a@https://example.com/a.tgz", {}, "` + integrity + `"]}}`
		if result := parseBun([]byte(tarball)); result.Dropped != 1 || result.Malformed || result.FormUnmodeled ||
			len(result.Entries) != 0 {
			t.Errorf("%s in a tarball: %q, %+v, want the entry counted", name, briefs(result), result)
		}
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
	if result := parseBun([]byte("\xef\xbb\xbf" + `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}}`)); !unmodeled(result) ||
		result.ErrorLine != 1 {
		t.Errorf("a byte-order mark: %+v, want not modeled at line 1", result)
	}
}

func TestParseBunDropsAndCaps(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "badname": ["bad name@1.0.0", "", {}, ""],
	  "token": ["` + token + `@1.0.0", "", {}, ""],
	  "long": ["` + strings.Repeat("a", maxNameLen+1) + `@1.0.0", "", {}, ""],
	  "creds": ["creds@1.0.0", "https://u:pw@npm.example.com/", {}, "sha512-bad"],
	  "ok": ["ok@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	if result.Dropped != 3 || result.DroppedValues != 2 || len(result.Entries) != 2 {
		t.Errorf("result = %+v, want 3 dropped, 2 values dropped and 2 listed", result)
	}
	// Bun's writer writes each entry as an array whose first element is its identifier.
	for _, entry := range []string{`"x"`, `[]`, `[1]`, `["bad name@1.0.0"]`} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
		  "entry": ` + entry + `}}`
		if result := parseBun([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("entry %s: %+v, want not modeled at line 2", entry, result)
		}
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
		{"scp style after git+ssh", "git+ssh://git@git.example.com:group/pkg.git#abc", kindGit, "", false},
		{"scp style after ssh", "ssh://git@git.example.com:group/pkg.git", kindGit, "", false},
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
		resolved, ok := resolvedInfo(testCase.raw, false)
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
		  "lodash": ["lodash@4.17.21", "", {}, "` + integrityB + `"]}}`,
			map[string]string{"esbuild@0.19.0": "1", "lodash@4.17.21": "-"}},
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
	  "c": {"version": "1.0.0", "dev": true, "peer": true}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 -/optional - - -", "b@1.0.0 -/peer - - -", "c@1.0.0 -/dev - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	// npm writes a flag only as true.
	flagged := strings.Replace(data, `"peer": true}}}`, `"peer": true},
	  "d": {"version": "1.0.0", "devOptional": "yes"}}}`, 1)
	if result := parseNPM([]byte(flagged)); !unmodeled(result) || result.ErrorLine != 5 {
		t.Errorf("a flag written as a string: %+v, want not modeled at line 5", result)
	}
}

// TestParseNPMEntriesThatAreNotObjects: npm writes each entry as an object, so an entry value that
// is not an object, null included, makes the file not modeled at its line, under node_modules and
// elsewhere, and {} is an entry.
func TestParseNPMEntriesThatAreNotObjects(t *testing.T) {
	for _, value := range []string{"null", "[]", `"x"`, "1", "true"} {
		data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}},
		  "node_modules/a": ` + value + `, "node_modules/b": {"version": "1.0.0"}}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("node_modules/a %s: %+v, want not modeled at line 2", value, result)
		}
		for _, key := range []string{"", "packages/x"} {
			data := `{"lockfileVersion": 3, "packages": {"` + key + `": ` + value + `, "node_modules/b": {"version": "1.0.0"}}}`
			if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
				t.Errorf("%q %s: %+v, want not modeled at line 1", key, value, result)
			}
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/b": {"version": "1.0.0"}}}`
	if result := parseNPM([]byte(data)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("{}: %+v, want one entry", result)
	}
}

// TestJSONMembersWithEscapedKeys: a key written with escapes is decoded, so `"p\u0061ckages"` is
// `packages` and a key with an escaped quote keeps it. JSON.stringify escapes no letter, so an npm
// lockfile with such a key is not modeled.
func TestJSONMembersWithEscapedKeys(t *testing.T) {
	data := `{"lockfileVersion": 3, "p\u0061ckages": {"node_modules/\u0061": {"version": "1.0.0"}}}`
	if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("an escaped letter in an npm lockfile: %+v, want not modeled at line 1", result)
	}
	var keys []string
	jsonMembers([]byte(`{"a\"b": 1, "plain": 2, "p\u0061ckages": 3}`), func(key string, _ []byte) bool {
		keys = append(keys, key)
		return true
	})
	if !reflect.DeepEqual(keys, []string{`a"b`, "plain", "packages"}) {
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

// hangLimit is the wall-clock time past which a parse counts as hung. It is wide, as coverage
// instrumentation, the race detector or a loaded runner slow a parse several times over, so a test
// that checks a bound on work counts the work or the bytes allocated instead of the time.
const hangLimit = 20 * time.Second

// within parses the file build makes at 256 KiB and at 1 MiB and fails the test when the larger
// allocates more than ten times what the smaller does, where a linear parse allocates four times
// and one that copies a growing part of the file for each record sixteen. An allocation under
// 64 KiB counts as 64 KiB, so a parse that allocates almost nothing at both sizes passes. The bytes
// allocated do not depend on how loaded the runner is, and the race detector, which inflates them,
// skips that check. A parse of the larger file that returns after more than hangLimit fails, and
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
	if elapsed := time.Since(start); elapsed > hangLimit {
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
		"npm, brackets": {parseNPM, func(size int) string { return strings.Repeat("[", size) }},
		"Bun, braces":   {parseBun, func(size int) string { return strings.Repeat(`{"a":`, size/5) }},
	} {
		t.Run(name, func(t *testing.T) {
			if result := within(t, testCase.parse, testCase.build); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	// npm's JSON.parse and Bun's reader read a file nested that deep, so one that is otherwise JSON
	// is not modeled.
	for name, testCase := range map[string]struct {
		parse func([]byte) parseResult
		data  string
	}{
		"npm, an unknown key":   {parseNPM, `{"lockfileVersion": 3, "extra": ` + deep + `, "packages": {}}`},
		"npm, a package field":  {parseNPM, `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "funding": ` + deep + `}}}`},
		"Bun, an unknown key":   {parseBun, `{"lockfileVersion": 1, "extra": ` + deep + `, "packages": {}}`},
		"Bun, a package's info": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"a": ["a@1.0.0", "", {"x": ` + deep + `}, ""]}}`},
	} {
		t.Run(name, func(t *testing.T) {
			if result := within(t, testCase.parse, fixed(testCase.data)); !unmodeled(result) {
				t.Errorf("result = %+v, want not modeled", result)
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
	// Odd short inputs, empty flow items, lone commas and colons among them, are read or refused
	// by every parser without a panic.
	parsers := []func([]byte) parseResult{parsePnpm, parseYarn, parseYarnState,
		parsePnpmModules, parseNPM, parseBun, parseManifest, parsePnpData}
	for _, odd := range []string{"", ":", ",", "{,}", "{:}", "[,]", "- ", "-", "---#", "...", "|",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {,}\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {:}\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {, :, }\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      :\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    deprecated: |\n",
		"__metadata:\n  version: 8\n\n\"a@patch:a@npm%3A1.0.0#&::\":\n  version: 1.0.0\n",
		"__metadata:\n  version: 1\n\n\"a@patch:a@npm%3A1.0.0#\":\n  locations:\n    - \"node_modules/a\"\n",
		"layoutVersion: 5\nx: |2\n skipped:\n", "extra: !<\n", "extra: !\n", "extra: &\n"} {
		for _, parse := range parsers {
			_ = parse([]byte(odd))
		}
	}
	for _, reference := range []string{"patch:", "patch:#", "patch:#::", "patch:a#", "patch:@#x"} {
		_ = patchedVersion(reference)
	}
	for _, locator := range []string{"", "::", "npm:1.0.0::", "npm:1.0.0::=", "npm:1.0.0::&&"} {
		_, _ = yarnArchiveURL(locator)
	}
	// An anchor or alias in a resolution is not modeled, never expanded, in linear time.
	if result := within(t, parsePnpm, laughs); !unmodeled(result) {
		t.Fatalf("anchors: %+v, want unmodeled", result)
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
// TestParseBunNeedsTheRootWorkspace: Bun's writer writes `workspaces` with the root under the
// empty key first, so a bun.lock without it is not modeled, and at a version Bun does not read it
// is unsupported, as Bun checks the version first.
func TestParseBunNeedsTheRootWorkspace(t *testing.T) {
	packages := `"packages": {"a": ["a@1.0.0", "", {}, ""]}}`
	for name, workspaces := range map[string]string{
		"missing":       ``,
		"null":          `"workspaces": null, `,
		"an array":      `"workspaces": [], `,
		"empty":         `"workspaces": {}, `,
		"a member only": `"workspaces": {"packages/w": {"name": "w"}}, `,
	} {
		if result := parseBun([]byte(`{"lockfileVersion": 1, ` + workspaces + packages)); !unmodeled(result) ||
			result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", name, result)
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
			if allocated > maxParseAllocation {
				t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
			}
		})
	}
}

// TestNPMLongEscapedKeysDecodeOnce: a package-lock.json at the size cap whose `packages` keys are
// long and escaped decodes and keeps each key once, so the parse stays within maxParseAllocation.
func TestNPMLongEscapedKeysDecodeOnce(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	stem := `node_modules/\u0061` + strings.Repeat("a", 380)
	data := lockfileAtTheCap(`{"lockfileVersion": 4, "packages": {`, ",", "}}", func(index int) string {
		return `"` + stem + strconv.Itoa(index) + `":{}`
	})
	result, allocated := allocatedBy(parseNPM, data)
	if result.Malformed || allocated > maxParseAllocation {
		t.Errorf("malformed %v, allocated %d bytes, want at most %d", result.Malformed, allocated,
			maxParseAllocation)
	}
}

// TestNPMRepeatedProjectEntryIsNotModeled: npm writes each entry as an object and each `packages`
// key once, so a project entry that is not an object, or repeated, makes the file not modeled at
// the first such place, whatever follows it.
func TestNPMRepeatedProjectEntryIsNotModeled(t *testing.T) {
	entries := `"node_modules/a": {"version": "1.0.0"}`
	for members, line := range map[string]int{
		`"": [],` + "\n" + `"": {"dependencies": {"a": "1.0.0"}}`:                  1,
		`"": {"dependencies": {"a": "1.0.0"}},` + "\n" + `"": {}`:                  2,
		`"": {},` + "\n" + `"": []`:                                                2,
		`"": {"dependencies": []},` + "\n" + `"": {"description": "\ud800"}`:       1,
		`"": {"dependencies": {"a": "1.0.0"}},` + "\n" + `"": {"extra": "\ud800"}`: 2,
	} {
		result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + members + `, ` + entries + `}}`))
		if !unmodeled(result) || result.ErrorLine != line {
			t.Errorf("%s: %+v, want not modeled at line %d", members, result, line)
		}
	}
}

// TestParsersBoundMemoryAtTheSizeCap: a lockfile at the size cap made of the smallest records,
// whether listed or each rejected, is read only up to the record cap, so a parse allocates a
// bounded amount however many records the file has.
func TestParsersBoundMemoryAtTheSizeCap(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	number := strconv.Itoa
	checkParseAllocation(t, map[string]sizeCapFixture{
		"npm version 3": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string { return `"node_modules/p` + number(index) + `":{"version":"1.0.0"}` }},
		"npm version 3, rejected": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string { return `"node_modules/p` + number(index) + `":{}` }},
		"npm version 3 members in other cases": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string {
				return `"node_modules/p` + number(index) + `":{"VERSION":1,"Version":1,"version":"1.0.0","DEV":0,"Dev":false}`
			}},
		"npm version 1 members in other cases": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string {
				return `"p` + number(index) + `":{"Version":1,"VERSION":1,"version":"1.0.0","Dependencies":1,"DEPENDENCIES":null}`
			}},
		"npm version 3, workspace entries": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":{}` }},
		"npm version 4 patched": {parseNPM, `{"lockfileVersion": 4, "packages": {`, ",", "}}",
			func(index int) string {
				return `"node_modules/p` + number(index) + `":{"version":"1.0.0","patched":{"integrity":"x` +
					number(index) + `"}}`
			}},
		"npm version 1": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":{"version":"1.0.0"}` }},
		"npm version 1, rejected": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string { return `"p ` + number(index) + `":{"version":"1.0.0"}` }},
		"Bun": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":["p` + number(index) + `@1.0.0","",{},""]` }},
		"Bun, rejected": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":["p ` + number(index) + `@1.0.0","",{},""]` }},
		"Bun, one package at every path": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `/a":["a@1.0.0","",{},""]` }},
		"Bun, workspaces": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {},`, ",", `}, "packages": {}}`,
			func(index int) string { return `"w` + number(index) + `":{"name":"w` + number(index) + `"}` }},
		"pnpm": {parsePnpm, "lockfileVersion: '9.0'\npackages:\n", "", "",
			func(index int) string { return "  p" + number(index) + "@1.0.0:\n    a: 1\n" }},
		"pnpm, rejected": {parsePnpm, "lockfileVersion: '9.0'\npackages:\n", "", "",
			func(index int) string { return "  p" + number(index) + "@x:\n    a: 1\n" }},
		"Yarn Classic": {parseYarn, "# yarn lockfile v1\n", "", "",
			func(index int) string { return "p" + number(index) + "@1:\n  version \"1.0.0\"\n" }},
		"Yarn Classic, rejected": {parseYarn, "# yarn lockfile v1\n", "", "",
			func(index int) string { return "p" + number(index) + "@1:\n  \n" }},
		"Yarn Berry": {parseYarn, "__metadata:\n  version: 8\n", "", "",
			func(index int) string {
				return "p" + number(index) + "@npm:1:\n  version: 1.0.0\n  resolution: \"p" + number(index) + "@npm:1.0.0\"\n"
			}},
	})
	// npm writes each key once, so a file of repeated keys is not modeled at the first repeat, within
	// the same allocation bound.
	for name, fixture := range map[string]sizeCapFixture{
		"npm version 3 repeated members": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string {
				return `"node_modules/p` + number(index) + `":{"version":"1.0.0","version":"1.0.0","dev":true,"dev":true}`
			}},
		"npm version 1 repeated members": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":{"version":"1.0.0","version":"1.0.0"}` }},
		"npm version 3, one repeated key": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(int) string { return `"node_modules/p":{"version":"1.0.0"}` }},
		"npm version 3, a repeated project entry": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(int) string { return `"":{}` }},
	} {
		data := lockfileAtTheCap(fixture.prefix, fixture.separator, fixture.suffix, fixture.record)
		if result, allocated := allocatedBy(fixture.parse, data); !unmodeled(result) || result.ErrorLine != 1 ||
			allocated > maxParseAllocation {
			t.Errorf("%s: %+v, allocated %d bytes, want not modeled at line 1 and at most %d", name, result,
				allocated, maxParseAllocation)
		}
	}
}

// yamlFlowFixtures are a file of each YAML format the line scanners read, one package and a line
// whose value is the flow text given, and how each reads a form it does not model.
func yamlFlowFixtures() map[string]struct {
	parse  func([]byte) parseResult
	before string
} {
	return map[string]struct {
		parse  func([]byte) parseResult
		before string
	}{
		"pnpm-lock.yaml": {parsePnpm, "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\nextra: "},
		"yarn.lock": {parseYarn, "__metadata:\n  version: 8\n\n\"foo@npm:1.0.0\":\n  version: 1.0.0\n" +
			"  resolution: \"foo@npm:1.0.0\"\n  extra: "},
		".yarn-state.yml": {parseYarnState, "__metadata:\n  version: 1\n\n\"foo@npm:1.0.0\":\n" +
			"  locations:\n    - \"node_modules/foo\"\n  extra: "},
		".modules.yaml": {parsePnpmModules, "layoutVersion: 5\nskipped:\n  - foo@1.0.0\nextra: "},
	}
}

// TestYAMLFlowNestingIsBounded: js-yaml reads nested flow collections by recursion with no limit
// of its own, and runs out of stack far past anything pnpm or Yarn writes, so a flow value nested
// maxFlowDepth deep is read and one deeper is not modeled in every YAML format, Berry's yarn.lock
// included, where it is no refusal. .modules.yaml models no flow collection but `{}` and `[]`, so
// either depth is not modeled there.
func TestYAMLFlowNestingIsBounded(t *testing.T) {
	for name, fixture := range yamlFlowFixtures() {
		for _, depth := range []int{maxFlowDepth, maxFlowDepth + 1} {
			value := strings.Repeat("[", depth) + strings.Repeat("]", depth)
			result := fixture.parse([]byte(fixture.before + value + "\n"))
			deep := depth > maxFlowDepth || name == ".modules.yaml"
			if result.Malformed || result.FormUnmodeled != deep {
				t.Errorf("%s, %d deep: %+v, want unmodeled %v and not malformed", name, depth, result, deep)
			}
		}
	}
}

// TestYAMLFlowKeysHoldNoNestedSequence: js-yaml keys a mapping by a sequence only when no element
// of it is a sequence, and refuses one that has one ("nested arrays are not supported inside
// keys" in storeMappingPair at 3.14.1 and 4.1.0), whether the key is in a flow mapping, with or
// without a value, or before a `:` in a flow sequence. A sequence element that is a mapping or a
// pair, or a nested sequence that is a pair's value, is no nested sequence.
func TestYAMLFlowKeysHoldNoNestedSequence(t *testing.T) {
	for _, value := range []string{"[[[a]]: 1]", "[[a, [b]]: 1]", "[[a, [b: 1]]: 1]", "{[[a]]: 1}",
		"{[[a]]}", "[[&x [a]] : 1]", "{b: 1, [[a]]: 1}"} {
		if got := yamlFlowVerdict(value, false); got != yamlNestingRefused {
			t.Errorf("%s: verdict %v, want refused", value, got)
		}
	}
	for _, value := range []string{"[[a]: 1]", "[[a: [b]]: 1]", "[[[a]: 1]: 1]", "[[{x: [y]}]: 1]",
		"{a: [[b]]}", "[[[a]], 1]", "{[a]: [[b]]}", "[[a], [[b]]]"} {
		if got := yamlFlowVerdict(value, false); got != yamlNestingRead {
			t.Errorf("%s: verdict %v, want read", value, got)
		}
	}
	// pnpm, .yarn-state.yml, .modules.yaml and Berry's yarn.lock read such a file as not modeled.
	malformed := map[string]bool{}
	for name, fixture := range yamlFlowFixtures() {
		result := fixture.parse([]byte(fixture.before + "[[[a]]: 1]\n"))
		if result.Malformed != malformed[name] || result.FormUnmodeled == malformed[name] {
			t.Errorf("%s: %+v, want malformed %v", name, result, malformed[name])
		}
	}
}

// TestYAMLFlowNestingBoundsMemory: a line at the size cap that opens a flow collection on every
// byte, closed or not, costs each YAML scanner a bounded amount, as the scan's state is a fixed
// size and stops at maxFlowDepth.
func TestYAMLFlowNestingBoundsMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	for name, fixture := range yamlFlowFixtures() {
		half := (maxLockfileSize - len(fixture.before) - 1) / 2
		for shape, value := range map[string]string{
			"unclosed": strings.Repeat("[", 2*half),
			"closed":   strings.Repeat("[", half) + strings.Repeat("]", half),
		} {
			result, allocated := allocatedBy(fixture.parse, []byte(fixture.before+value+"\n"))
			if result.Malformed || !result.FormUnmodeled || allocated > maxParseAllocation {
				t.Errorf("%s, %s: malformed %v, unmodeled %v, allocated %d bytes, want unmodeled within %d",
					name, shape, result.Malformed, result.FormUnmodeled, allocated, maxParseAllocation)
			}
		}
	}
}

// TestPnpmUnreadFlowMappingsBoundMemory: a pnpm-lock.yaml at the size cap with a flow mapping
// the scanner does not read on every line, each with more keys than a small map holds, is
// checked for repeated keys against one reused key set and keeps none of the values, so the
// parse allocates a bounded amount however many mappings the file has.
func TestPnpmUnreadFlowMappingsBoundMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	prefix := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\nextra:\n"
	data := lockfileAtTheCap(prefix, "", "", func(int) string {
		return "  - {a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8, i: 9}\n"
	})
	result, allocated := allocatedBy(parsePnpm, data)
	if result.Malformed || result.FormUnmodeled || result.Truncated || len(result.Entries) != 1 ||
		allocated > maxParseAllocation {
		t.Errorf("%+v, allocated %d bytes, want foo listed within %d", result, allocated, maxParseAllocation)
	}
}

// TestHeldKeysKeepDigestsApart: a key longer than a package name is held as a NUL byte and its
// digest, and an escape such as `\0` can decode a key to the same bytes, which js-yaml takes as
// another key, so a key with a NUL is held as its digest too, and neither repeats the other in a
// block mapping, a flow mapping or a plain key set.
func TestHeldKeysKeepDigestsApart(t *testing.T) {
	long := strings.Repeat("a", maxNameLen+1)
	lookalike := "\x00" + locationIdentity(long)
	var budget recordBudget
	keys := pnpmMappingKeys{}
	var flow pnpmFlowKeys
	flow.reset()
	var stack pnpmKeyStack
	for _, key := range []string{long, lookalike} {
		if keys.repeated(key, &budget) || flow.repeated(key, &budget) || stack.key(key, 0, false, &budget) {
			t.Errorf("%q repeats a key, want the long key and its look-alike apart", key)
		}
	}
	for _, key := range []string{long, lookalike} {
		if !keys.repeated(key, &budget) || !flow.repeated(key, &budget) || !stack.key(key, 0, false, &budget) {
			t.Errorf("%q a second time is no repeat, want one", key)
		}
	}
}

// TestParseNPMEntryMembersBoundMemory: one npm entry made of distinct members up to the size cap,
// in `packages` and in a version 1 `dependencies` tree, is read in one pass that keeps a slice of
// each member it reads, so the parse allocates a bounded amount however many members the entry
// has. npm writes each key once, so an entry of one repeated member is not modeled, within the
// same bound.
func TestParseNPMEntryMembersBoundMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks these")
	}
	// An escaped key, such as `\u0001`, is decoded rather than copied, the most a member costs.
	escape := string(rune('\\')) + `u0001`
	members := map[string]func(int) string{
		"distinct": func(index int) string { return `"m` + strconv.Itoa(index) + `":0` },
		"repeated": func(int) string { return `"version":"1.0.0"` },
		"escaped":  func(index int) string { return `"` + escape + strconv.Itoa(index) + `":0` },
	}
	// The project entry is scanned once for its fields, its declarations and its workspace
	// patterns, and its own members list nothing.
	layouts := map[string]string{
		"packages":  `{"lockfileVersion": 3, "packages": {"node_modules/a": {`,
		"version 1": `{"lockfileVersion": 1, "dependencies": {"a": {`,
		"project":   `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}, "": {`,
	}
	for memberName, member := range members {
		for layoutName, prefix := range layouts {
			data := lockfileAtTheCap(prefix, ",", "}}}", member)
			result, allocated := allocatedBy(parseNPM, data)
			listed := len(result.Entries) == 1 && result.Dropped == 0
			switch {
			case memberName == "repeated":
				listed = unmodeled(result)
			case layoutName != "project":
				listed = len(result.Entries) == 0 && result.Dropped == 1
			}
			if result.Malformed || !listed {
				t.Errorf("%s, %s: %+v, want the entry read", memberName, layoutName, result)
			}
			if allocated > maxParseAllocation {
				t.Errorf("%s, %s: allocated %d bytes, want at most %d", memberName, layoutName,
					allocated, maxParseAllocation)
			}
		}
	}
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

// TestScpGitLocationsKeepTheirKind: npm and Yarn Classic write a git dependency on a host that
// hosted-git-info does not know with the scp-style address it was declared with after `git+ssh://`
// (addGitSha in pacote 21 and 22, git-resolver.js in Yarn 1.22.22), and Berry writes it after
// `git+ssh://` or `ssh://` (resolveUrl in plugin-git at 4.9.2). Such a location is not a URL, so its
// host is withheld and counted, and it keeps the git kind, so one repository at two commits is two
// rows.
func TestScpGitLocationsKeepTheirKind(t *testing.T) {
	first, second := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, scheme := range []string{"git+ssh", "ssh", "GIT+SSH"} {
		location := scheme + "://git@git.example.com:group/pkg.git#"
		npm := `{"lockfileVersion": 3, "packages": {
		  "node_modules/pkg": {"version": "1.0.0", "resolved": "` + location + first + `"},
		  "node_modules/x/node_modules/pkg": {"version": "1.0.0", "resolved": "` + location + second + `"},
		  "node_modules/x": {"version": "1.0.0"}}}`
		classic := "# yarn lockfile v1\n\n\n\"pkg@" + location + first + "\":\n  version \"1.0.0\"\n" +
			"  resolved \"" + location + first + "\"\n\n\"pkg@" + location + second + "\":\n" +
			"  version \"1.0.0\"\n  resolved \"" + location + second + "\"\n"
		berry := "__metadata:\n  version: 8\n\n\"pkg@" + location + "commit=" + first + "\":\n" +
			"  version: 1.0.0\n  resolution: \"pkg@" + location + "commit=" + first + "\"\n\n" +
			"\"pkg@" + location + "commit=" + second + "\":\n  version: 1.0.0\n" +
			"  resolution: \"pkg@" + location + "commit=" + second + "\"\n"
		for format, result := range map[string]parseResult{"npm": parseNPM([]byte(npm)),
			"Yarn Classic": parseYarn([]byte(classic)), "Berry": parseYarn([]byte(berry))} {
			var rows []string
			for _, entry := range briefs(result) {
				if strings.HasPrefix(entry, "pkg@") {
					rows = append(rows, entry[:strings.Index(entry, " ")]+entry[strings.LastIndex(entry, "/"):])
				}
			}
			want := []string{"pkg@1.0.0/- git - -", "pkg@1.0.0/- git - -"}
			if format == "npm" {
				want = []string{"pkg@1.0.0/prod git - -", "pkg@1.0.0/prod git - -"}
			}
			if !reflect.DeepEqual(rows, want) || result.DroppedValues != 2 || result.Dropped != 0 ||
				result.Malformed || result.FormUnmodeled {
				t.Errorf("%s, %s: %q, %+v, want %q and two dropped values", format, scheme, rows,
					result, want)
			}
		}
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
    "esbuild": ["esbuild@0.20.2", "", {"hasInstallScript": true, "bin": {"esbuild": "bin/esbuild"}}, "` + integrityC + `"],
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

// TestParseBunRegistryEntryNeedsFourElements: Bun's writer writes a registry entry with its
// registry, metadata and integrity, so one with fewer than four elements is not modeled, at its
// line. A versionless entry with fewer is skipped without a count.
func TestParseBunRegistryEntryNeedsFourElements(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "dir": ["dir@file:../dir", {}],
	  "ok": ["ok@1.0.0", "", {}, ""]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"ok@1.0.0 indirect/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for _, entry := range []string{`["a@1.0.0"]`, `["b@1.0.0", ""]`, `["c@1.0.0", "", {}]`} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
		  "ok": ["ok@1.0.0", "", {}, ""], "a": ` + entry + `}}`
		if result := parseBun([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("%s: %+v, want not modeled at line 2", entry, result)
		}
	}
}

// TestParseBunRegistryElementTypes: Bun writes a registry entry as a string registry, empty for the
// default, a metadata object and a string integrity, so an entry with another type in one of those
// places is not modeled, at its line. A versionless entry is skipped.
func TestParseBunRegistryElementTypes(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "g": ["g@1.0.0", "https://npm.example.com/", {"hasInstallScript": true}, "` + integrityA + `"],
	  "h": ["h@github:o/h", {}, "abc"],
	  "ok": ["ok@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	want := []string{"g@1.0.0 indirect/- remote npm.example.com ++", "ok@1.0.0 indirect/- remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Entries[0].InstallScript != installScriptYes {
		t.Errorf("result = %+v, want %q", result, want)
	}
	for _, entry := range []string{`["a@1.0.0", 5, {}, "` + integrityA + `"]`, `["b@1.0.0", null, {}, "` + integrityA + `"]`,
		`["c@1.0.0", "", "{}", "` + integrityA + `"]`, `["d@1.0.0", "", [], "` + integrityA + `"]`,
		`["e@1.0.0", "", {}, null]`, `["f@1.0.0", "", {}, {"sha512": "x"}]`} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
		  "a": ` + entry + `}}`
		if result := parseBun([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("%s: %+v, want not modeled at line 2", entry, result)
		}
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
		if resolved, ok := resolvedInfo(raw, false); resolved.Kind != kindGit || resolved.Host != "" || ok != want {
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

// TestClassicGitURLAsWritten: isVersion tests the location's text with its two `https?:`
// patterns and counts the segments of url.parse's path, which keeps percent escapes and the query
// as written. A location url.parse may read otherwise, by trimming its ends, reading a backslash
// as `/` or ending its host elsewhere, is undecided, and its entry is dropped and counted.
func TestClassicGitURLAsWritten(t *testing.T) {
	type verdict struct{ git, decided bool }
	for location, want := range map[string]verdict{
		"https://github.com/owner/repo%2Fextra#abc": {true, true},
		"https://github.com/owner/repo#abc":         {true, true},
		"https://github.com/owner/repo?a/b#abc":     {false, true},
		"https://github.com/owner?a/b#abc":          {true, true},
		"HTTPS://GitHub.com:443/owner/repo#abc":     {true, true},
		"https://git@github.com/owner/repo":         {true, true},
		"https://github.com/a/b/c#abc":              {false, true},
		"https://example.com/a/b#abc":               {false, true},
		"https://example.com/a%2Fb.git#abc":         {true, true},
		"HTTPS://example.com/a.git":                 {false, true},
		"https://example.com/a.git#":                {false, true},
		"https://example.com/a#b.git":               {true, true},
		"https:github.com/owner/repo":               {false, true},
		"ftp://github.com/owner/repo":               {false, true},
		" https://github.com/owner/repo":            {false, false},
		"https://github.com/owner/repo/ ":           {false, false},
		`https://github.com\owner\repo`:             {false, false},
		"https://github.com;a/b":                    {false, false},
		"https://github.com%2F/owner/repo":          {false, false},
		"https://%ZZ@github.com/owner/repo":         {false, false},
		"https://example.com/a?b\\c":                {false, true},
	} {
		if git, decided := classicGitURL(location); git != want.git || decided != want.decided {
			t.Errorf("classicGitURL(%q) = %v, %v, want %v, %v", location, git, decided, want.git,
				want.decided)
		}
	}
	data := "# yarn lockfile v1\n\n" +
		"foo@^1:\n  version \"1.0.0\"\n  resolved \"https://github.com/owner/repo%2Fextra#abcdef\"\n\n" +
		"bar@^1:\n  version \"1.0.0\"\n  resolved \"https://github.com\\\\owner\\\\repo#abcdef\"\n"
	result := parseYarn([]byte(data))
	if want := []string{"foo@1.0.0 -/- git github.com -"}; !reflect.DeepEqual(briefs(result), want) ||
		result.Dropped != 1 {
		t.Errorf("entries = %q, dropped %d, want %q and 1", briefs(result), result.Dropped, want)
	}
	// url.parse lowercases the host before isVersion's test, so the row is git, and the host as
	// written fails the lowercase host check, so it is withheld and counted.
	result = parseYarn([]byte("# yarn lockfile v1\n\nfoo@^1:\n  version \"1.0.0\"\n" +
		"  resolved \"https://GitHub.com/owner/repo#abcdef\"\n"))
	if want := []string{"foo@1.0.0 -/- git - -"}; !reflect.DeepEqual(briefs(result), want) ||
		result.Dropped != 0 || result.DroppedValues != 1 {
		t.Errorf("uppercase host: entries = %q, dropped %d and %d, want %q, 0 and 1", briefs(result),
			result.Dropped, result.DroppedValues, want)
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
		"'it''s'": "it's", `"a\"b"`: `a"b`, `"a\x41"`: "aA", `"plain"`: "plain", "'x": "'x",
		`"\L\uD83D\uDE00"`: "\u2028\U0001F600",
		// js-yaml writes a \U escape up to U+FFFF as one UTF-16 code unit too, so a pair in
		// either form, or mixed, is one character.
		`"\U0000D83D\U0000DE00"`: "\U0001F600", `"\uD83D\U0000DE00"`: "\U0001F600",
		`"\U0000D83D\uDE00"`: "\U0001F600",
		// js-yaml sums a \U escape's digits with a 32-bit shift and keeps the low 16 bits of a
		// negative sum, and wraps the surrogates of one past U+10FFFF (charFromCodepoint).
		`"\U80000072esolution"`: "resolution", `"\U04010000"`: "\U00010000",
		`"\UFFFFFFFF"`: "\uFFFF", `"\uD800\U04010000"`: "\xed\xa0\x80\U00010000",
		// A lone surrogate stays one, apart from U+FFFD.
		`"\uD800"`: "\xed\xa0\x80", `"\uDC00x"`: "\xed\xb0\x80x", `"\uD800x\uDC00"`: "\xed\xa0\x80x\xed\xb0\x80",
	} {
		if got := unquote(text); got != want {
			t.Errorf("unquote(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestParseNPMTheVersionDecidesTheMaps: a top level of null is malformed and any other one that is
// not an object is not modeled, as arborist reads it as a lockfile with no packages. npm writes
// `packages` at versions 2 to 4, with a `dependencies` object beside it only at version 2, and
// `dependencies` alone at version 1, so a file with other maps, or a map of another type, is not
// modeled at its line, and a version 2 file is read for `packages` only.
func TestParseNPMTheVersionDecidesTheMaps(t *testing.T) {
	if result := parseNPM([]byte("null")); !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("null: %+v, want malformed", result)
	}
	for _, data := range []string{"[]", `"lockfile"`, "3"} {
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", data, result)
		}
	}
	for name, data := range map[string]string{
		"version 3, leftover dependencies":    `{"lockfileVersion": 3, "packages": {}, "dependencies": {"a": {"version": "1.0.0"}}}`,
		"version 3, dependencies an array":    `{"lockfileVersion": 3, "dependencies": [], "packages": {}}`,
		"version 2, no packages":              `{"lockfileVersion": 2, "dependencies": {"a": {"version": "1.0.0"}}}`,
		"version 2, dependencies an array":    `{"lockfileVersion": 2, "packages": {}, "dependencies": []}`,
		"version 3, null packages":            `{"lockfileVersion": 3, "packages": null, "dependencies": {"a": {"version": "1.0.0"}}}`,
		"version 1, packages":                 `{"lockfileVersion": 1, "packages": {}, "dependencies": {}}`,
		"version 1, dependencies an array":    `{"lockfileVersion": 1, "dependencies": []}`,
		"no version, dependencies a string":   `{"dependencies": "a"}`,
		"version 4, dependencies beside it":   `{"lockfileVersion": 4, "packages": {}, "dependencies": {}}`,
		"version 2, packages false":           `{"lockfileVersion": 2, "packages": false, "dependencies": {}}`,
		"version 1, dependencies false":       `{"lockfileVersion": 1, "dependencies": false}`,
		"version 1, nested dependencies null": `{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": null}}}`,
	} {
		if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", name, result)
		}
	}
	result := parseNPM([]byte(`{"lockfileVersion": 2, "packages": {"": {"dependencies": {"b": "^2.0.0"}},
	  "node_modules/b": {"version": "2.0.0"}}, "dependencies": {"a": {"version": "1.0.0"}}}`))
	clean(t, result)
	if got, want := briefs(result), []string{"b@2.0.0 direct_root/prod - - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("version 2: entries = %q, want %q", got, want)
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

// TestParsePnpmUnclosedInlineResolution: an inline resolution mapping with no closing brace on
// its line, which js-yaml reads on over the next lines, makes the file
// js_lockfile_form_unmodeled at its line, and complete inline and block mappings are read.
func TestParsePnpmUnclosedInlineResolution(t *testing.T) {
	broken := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "\n"
	if result := parsePnpm([]byte(broken)); !unmodeled(result) || result.ErrorLine != 6 {
		t.Errorf("unclosed: %+v, want unmodeled at line 6", result)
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
			"shorthand@o/shorthand:\n  version dev\n  resolved \"https://codeload.github.com/o/shorthand/tar.gz/abc\"\n\n" +
			"\"local@file:../local\":\n  version dev\n\n" +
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
		"npm:1.0.0::%5F%5FarchiveUrl=https%3A%2F%2Fa.example%2F": "https://a.example/",
		// querystring.parse reads the first only, as one string.
		"npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.example%2F" + strings.Repeat("&", 1000) +
			"__archiveUrl=https%3A%2F%2Fb.example%2F": "https://a.example/",
	} {
		if got, unread := yarnArchiveURL(locator); got != want || unread {
			t.Errorf("yarnArchiveURL(%q) = %q, %v, want %q", locator, got, unread, want)
		}
	}
	if got, unread := yarnArchiveURL("npm:1.0.0::__archiveUrl=%zz"); got != "" || !unread {
		t.Errorf("an undecodable archive URL = %q, %v, want empty and unread", got, unread)
	}
	// querystring.parse gives a repeated binding as an array, which NpmHttpFetcher refuses, and
	// does not read one past its 1,000th field, so neither names the location.
	for _, locator := range []string{
		"npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.example%2F&__archiveUrl=https%3A%2F%2Fb.example%2F",
		"npm:1.0.0::x=1" + strings.Repeat("&", 1000) + "__archiveUrl=https%3A%2F%2Fa.example%2F",
	} {
		if got, unread := yarnArchiveURL(locator); got != "" || !unread {
			t.Errorf("yarnArchiveURL(%.60q) = %q, %v, want empty and unread", locator, got, unread)
		}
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
// entries, each recorded by Yarn's cache checksum, remote as the registry locator they patch, and
// patched, and neither merges with the unpatched package.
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
	want := []string{"a@1.0.0 -/- remote - +", "a@1.0.0 -/- remote - +", "a@1.0.0 -/- remote - +"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if got := patchedColumn(result); !reflect.DeepEqual(got, []string{patchedNo, patchedYes,
		patchedYes}) {
		t.Errorf("patched = %q, want the registry copy 0 and each patch 1", got)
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
// lockfile, and so does the table for pnpm. npm's writer writes none, so an npm lockfile that
// starts with one is not modeled at line 1.
func TestByteOrderMarkIsRemoved(t *testing.T) {
	bom := "\xef\xbb\xbf"
	pnpm := parsePnpm([]byte(bom + "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n"))
	if pnpm.Malformed || len(pnpm.Entries) != 1 {
		t.Errorf("pnpm: %+v, want a listed", pnpm)
	}
	npm := parseNPM([]byte(bom + `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}`))
	if !unmodeled(npm) || npm.ErrorLine != 1 {
		t.Errorf("npm: %+v, want not modeled at line 1", npm)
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
	// stringify.js quotes a descriptor or value only when shouldWrapKey says so, so a descriptor
	// that starts with a letter and has no colon is bare, and so is a path with no `./`.
	data := "# yarn lockfile v1\n\n\n" +
		"foo@./vendor/foo-1.0.0.tgz:\n  version \"1.0.0\"\n  resolved \"./vendor/foo-1.0.0.tgz#abc\"\n\n" +
		"foo@other/foo-1.0.0.tgz:\n  version \"1.0.0\"\n  resolved other/foo-1.0.0.tgz#def\n\n" +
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
// directory outside the linked strategy's store, in the project or outside it, is one local row
// keyed by the target's path, when its entry has no record of where it came from.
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
		if _, ok := resolvedInfo(location, false); ok {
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

// TestParseBunPackageArrayIsReadByPlace: a `packages` array with more elements than Bun writes, or
// a workspace that is not an object, makes the file not modeled, without keeping each element.
func TestParseBunPackageArrayIsReadByPlace(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1"}}}, "packages": {` +
		`"a": ["a@1.0.0", "", {}, "` + integrityA + `", 0` + strings.Repeat(",0", 1<<20) + `],` +
		`"b": ["b@1.0.0", "", {"hasInstallScript": true}, "` + integrityA + `"]}}`
	result, allocated := allocatedBy(parseBun, []byte(data))
	if !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("result = %+v, want not modeled at line 1", result)
	}
	if !raceEnabled && allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
	if result := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": null}, "packages": {}}`)); !unmodeled(result) {
		t.Errorf("a null workspace: %+v, want not modeled", result)
	}
}

// TestManyMembersAreReadWithoutADecoder: an object of a million members that no budget counts,
// as an entry with keys npm does not read, is scanned without decoding each key. The form check
// compares the first maxRecordsPerFile keys of an object and stops at a repeated one, so a million
// repeats of one key are not modeled, and repeats past those keys are scanned, with the parse past
// the form check allocating at most 4 MiB.
func TestManyMembersAreReadWithoutADecoder(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	repeats := strings.Repeat(`,"x":0`, 1<<20)
	data := `{"lockfileVersion": 3, "packages": {"": {"x":0` + repeats + `}, "node_modules/a": {"version": "1.0.0"}}}`
	if result, allocated := allocatedBy(parseNPM, []byte(data)); !unmodeled(result) || allocated > 4<<20 {
		t.Errorf("repeats: %+v, allocated %d bytes, want not modeled and at most 4 MiB", result, allocated)
	}
	var distinct strings.Builder
	for index := range maxRecordsPerFile {
		distinct.WriteString(`,"x` + strconv.Itoa(index) + `":0`)
	}
	data = `{"lockfileVersion": 3, "packages": {"": {"x":0` + distinct.String() + repeats +
		`}, "node_modules/a": {"version": "1.0.0"}}}`
	_, checked := allocatedBy(func(data []byte) parseResult {
		npmWriterForm(data, 3, false)
		return parseResult{}
	}, []byte(data))
	if result, allocated := allocatedBy(parseNPM, []byte(data)); len(result.Entries) != 1 || allocated > checked+4<<20 {
		t.Errorf("repeats past the compared keys: %d entries, allocated %d bytes, the form check %d, want a listed and at most 4 MiB more",
			len(result.Entries), allocated, checked)
	}
	for raw, want := range map[string]string{`"a"`: "a", `"ab"`: "ab", `"é"`: "é", "\"\xff\"": "�"} {
		if got, ok := jsonKey([]byte(raw)); !ok || got != want {
			t.Errorf("jsonKey(%q) = %q, %v, want %q", raw, got, ok, want)
		}
	}
}

// TestValidHostLabelsAndPorts: a host's labels are 1 to 63 characters with a letter or digit at
// both ends, and a port is 1 to 65535. An IPv4 address passes in its dotted-decimal form only, and
// a label starting `xn--` does not.
func TestValidHostLabelsAndPorts(t *testing.T) {
	for host, want := range map[string]bool{
		"registry.npmjs.org": true, "example.com:8080": true, "example.com:1": true,
		"example.com:65535": true, "10.0.0.1": true, "10.0.0.1:4873": true, "a-b.example.com": true,
		strings.Repeat("a", 63) + ".com": true,
		"example.com:0":                  false, "example.com:99999": false, "example.com:65536": false,
		"example-.com": false, "a-.b": false, "a.-b": false, "a..b": false,
		strings.Repeat("a", 64) + ".com": false,
		// A label an IDNA implementation checks, and an IPv4 address in a form URL parsers rewrite.
		"xn--nxasmq6b.example": false, "registry.xn--p1ai": false, "127.1": false,
		"0x7f.0.0.1": false, "1.2.3.04": false, "1.2.3.4.5": false, "256.1.1.1": false, "0x": false,
		"127.0.0.1:8080": true, "xn.example.com": true, "1.2.3.example": true, "a.0x7g": true,
	} {
		if got := validHost(host, true); got != want {
			t.Errorf("validHost(%q) = %v, want %v", host, got, want)
		}
	}
	// git and ssh read a host as an address only when every label is a number.
	for host, want := range map[string]bool{"build.0xabc": true, "1.2.3.example": true, "127.1": false,
		"0x7f.0.0.1": false, "10.0.0.1": true, "registry.xn--p1ai": false} {
		if got := validHost(host, false); got != want {
			t.Errorf("ssh validHost(%q) = %v, want %v", host, got, want)
		}
	}
	if found, ok := resolvedInfo("git+ssh://git@build.0xabc/repo.git", false); !ok || found.Host != "build.0xabc" {
		t.Errorf("git+ssh build.0xabc: %+v %v, want the host kept", found, ok)
	}
	// git fetches git+https with libcurl, which reads hosts as getaddrinfo does, and a plain
	// https tarball is read by the WHATWG parser.
	if found, ok := resolvedInfo("git+https://build.0xabc/repo.git", false); !ok || found.Host != "build.0xabc" {
		t.Errorf("git+https build.0xabc: %+v %v, want the host kept", found, ok)
	}
	if found, ok := resolvedInfo("git+https://127.1/repo.git", false); ok || found.Host != "" {
		t.Errorf("git+https 127.1: %+v %v, want the host dropped", found, ok)
	}
	if found, ok := resolvedInfo("https://build.0xabc/a.tgz", false); ok || found.Host != "" {
		t.Errorf("https build.0xabc: %+v %v, want the host dropped", found, ok)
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
			ranges[each] = name + "@^1.0." + strconv.Itoa(each)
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
		"berry, quoted list":            {berry(`"a@npm:^1.0.0, a@npm:^1.1.0"`), 0},
		"berry, unquoted":               {berry(`a@npm:^1.0.0`), 0},
		"classic, per descriptor":       {classic(`"@s/a@^1.0.0", "@s/a@^1.1.0"`), 0},
		"classic, unquoted":             {classic(`a@^1.0.0, a@^1.1.0`), 0},
		"classic, a comma inside":       {classic(`"a@file:../x, y.tgz", a@^1.0.0`), 0},
	} {
		result := parseYarn([]byte(testCase.data))
		if testCase.line == 0 && (result.Malformed || result.FormUnmodeled || len(result.Entries) != 1) {
			t.Errorf("%s: %+v, want one entry", name, result)
		}
		if testCase.line != 0 && (!unmodeled(result) || result.ErrorLine != testCase.line) {
			t.Errorf("%s: unmodeled %v at line %d, want line %d", name, result.FormUnmodeled, result.ErrorLine, testCase.line)
		}
	}
	// A Classic header with a quote that does not close is not one Yarn 1's writer or npm's emits,
	// and one quoted where stringify.js does not quote is npm's, whose fields are quoted too, so the
	// file is refused at the first bare one.
	for name, test := range map[string]struct {
		header string
		line   int
	}{
		"classic, unclosed descriptor":  {`"a@^1.0.0, a@^1.1.0`, 4},
		"classic, second item unclosed": {`"@s/a@^1.0.0", "@s/a@^1.1.0`, 4},
		"classic, quoted needlessly":    {`"a@^1.0.0", "a@^1.1.0"`, 5},
	} {
		if result := parseYarn([]byte(classic(test.header))); !result.FormUnmodeled || result.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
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
// inline value ends that entry and is counted, having no resolution.
func TestParsePnpmPackageLineWithoutAKey(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	if result := parsePnpm([]byte(head + "  b@2.0.0\n    resolution: {tarball: https://e.example.com/b.tgz}\n")); !unmodeled(result) || result.ErrorLine != 7 {
		t.Errorf("no colon: %+v, want unmodeled at line 7", result)
	}
	result := parsePnpm([]byte(head + "  c@1.0.0: {}\n  '? d': {}\n"))
	if got, want := briefs(result), []string{"a@1.0.0 -/- remote - ++"}; !reflect.DeepEqual(got, want) ||
		result.Dropped != 2 || result.Malformed || result.FormUnmodeled {
		t.Errorf("inline values: %q, %d dropped, want %q and 2", got, result.Dropped, want)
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
		if resolved, ok := resolvedInfo(raw, false); resolved.Kind != kindLocal || resolved.Host != "" || ok != want {
			t.Errorf("%s: %+v, %v, want local with no host and ok %v", raw, resolved, ok, want)
		}
	}
	for raw, want := range map[string]bool{
		"git+file://user:hunter2@localhost/tmp/repo.git#abcdef": false, "git+file://bob@localhost/tmp/repo.git#a": false,
		"git+file://git@localhost/tmp/repo.git#a": true, "git+file:///tmp/x?q=1#abc": false, "git+file:///tmp/x#abc": true,
	} {
		if resolved, ok := resolvedInfo(raw, false); resolved.Kind != kindGit || resolved.Host != "" || ok != want {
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
		resolved, ok := resolvedInfo(raw, false)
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

// TestBunDependencyRangeMustBeAString: Bun's writer writes each workspace dependency's range as a
// string, so one of another type makes the file not modeled rather than the package read as direct.
func TestBunDependencyRangeMustBeAString(t *testing.T) {
	for _, value := range []string{`1`, `null`, `{}`, `["^1.0.0"]`} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {"a": ` + value + `}}},
		  "packages": {"a": ["a@1.0.0", "", {}, "` + sri("sha512", "a") + `"]}}`
		if result := parseBun([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("range %s: %+v, want not modeled at line 1", value, result)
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
// read into that entry, and a `? key` followed by anything else, or by nothing, which js-yaml can
// read as a key with a null value or a multi-line key, is js_lockfile_form_unmodeled at the key's line.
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
		if testCase.line != 0 && (result.Malformed || !result.FormUnmodeled || result.Undecided ||
			result.ErrorLine != testCase.line) {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, testCase.line)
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
	if elapsed := time.Since(start); elapsed > hangLimit {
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

// TestNPMLongMemberKeyCostsNoMemoryPerName: a member key of about 2,000 bytes that declares
// 39,000 names is looked up under for each name without a copy of the key, so the parse stays
// within maxParseAllocation, and the name at the top is still direct.
func TestNPMLongMemberKeyCostsNoMemoryPerName(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	member := "packages/" + strings.Repeat("m", 2030)
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/*"]}, "` + member +
		`": {"name": "app", "version": "1.0.0", "dependencies": {`)
	for index := range 39000 {
		if index > 0 {
			data.WriteString(", ")
		}
		data.WriteString(`"d` + strconv.Itoa(index) + `": "*"`)
	}
	data.WriteString(`}}, "node_modules/app": {"resolved": "` + member + `", "link": true},
	  "node_modules/d0": {"version": "1.0.0"}}}`)
	result, allocated := allocatedBy(parseNPM, []byte(data.String()))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"d0@1.0.0 direct_workspace/prod - - -"}) {
		t.Errorf("entries = %q", got)
	}
	if allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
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
// A git-hosted tarball those versions wrote the same way is read as pnpm reads it, as a registry
// package with no location, because pnpm rebuilds only a `file:` one.
func TestParsePnpmFileTarballWithoutTarballField(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  tar-gz-pkg@file:../tar-gz-pkg-1.0.0.tar.gz:\n    resolution: {integrity: " + integrityA + "}\n    version: 1.0.0\n\n" +
		"  two@file:../a/two.tgz:\n    resolution: {}\n    version: 2.0.0\n\n" +
		"  two@file:../b/two.tgz:\n    resolution: {}\n    version: 2.0.0\n\n" +
		"  three@file:../three-" + token + ".tgz:\n    resolution: {}\n    version: 3.0.0\n\n" +
		"  four@file:../four.tgz:\n    resolution: {tarball: file:../four.tgz}\n    version: 4.0.0\n\n" +
		"  five@https://codeload.github.com/owner/five/tar.gz/0123456789abcdef0123456789abcdef01234567:\n" +
		"    resolution: {integrity: " + integrityB + "}\n    version: 5.0.0\n"
	result := parsePnpm([]byte(data))
	want := []string{"five@5.0.0 -/- remote - ++", "four@4.0.0 -/- local - -", "tar-gz-pkg@1.0.0 -/- local - ++",
		"three@3.0.0 -/- local - -", "two@2.0.0 -/- local - -", "two@2.0.0 -/- local - -"}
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
	if result := parseYarn([]byte("a@^1.0.0:\n  version \"1.0.0\"\n")); !result.FormUnmodeled {
		t.Errorf("an entry with no marker: %+v, want unmodeled", result)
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

// TestYarnBerryGitCommitKeyAsWritten: querystring.parse keeps a field whose value does not decode
// and splits only at `&`, so `commit=%ZZ` and `commit=a;b` name a commit, which Go's ParseQuery
// skipped. A key with a percent escape may decode to `commit`, so its entry is dropped and
// counted, as a patch of such a source is.
func TestYarnBerryGitCommitKeyAsWritten(t *testing.T) {
	entry := func(name, fragment string) string {
		return "\"" + name + "@https://github.com/o/" + name + ".git\":\n  version: 1.0.0\n" +
			"  resolution: \"" + name + "@https://github.com/o/" + name + ".git#" + fragment + "\"\n\n"
	}
	data := "__metadata:\n  version: 8\n\n" + entry("bad", "commit=%ZZ") + entry("semi", "commit=a;b") +
		entry("plain", "head=main") + entry("escaped", "co%6Dmit=abc")
	result := parseYarn([]byte(data))
	want := []string{"bad@1.0.0 -/- git - -", "plain@1.0.0 -/- remote github.com -",
		"semi@1.0.0 -/- git github.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Dropped != 1 {
		t.Errorf("entries = %q, dropped %d, want %q and 1", got, result.Dropped, want)
	}
	for locator, want := range map[string][2]bool{"x#commit=a": {true, true}, "x": {false, true},
		"x#a=1&commit": {true, true}, "x#%63ommit=a": {false, false}, "x#a%3D=1": {false, false},
		"x#" + strings.Repeat("a&", 1000) + "commit=a": {false, true}} {
		if git, decided := yarnGitCommit(locator); git != want[0] || decided != want[1] {
			t.Errorf("yarnGitCommit(%.40q) = %v, %v, want %v, %v", locator, git, decided, want[0], want[1])
		}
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
		// js-yaml refuses any field repeated in one dependency, not only its `version`.
		"a dependency's specifier": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"      foo:\n        specifier: ^1.0.0\n        specifier: ^2.0.0\n        version: 1.0.0\n", 7},
		"a dependency's quoted specifier": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"      foo:\n        specifier: ^1.0.0\n        'specifier': ^2.0.0\n        version: 1.0.0\n", 7},
		"a version 6 top-level dependency's specifier": {"lockfileVersion: '6.0'\ndependencies:\n" +
			"  foo:\n    specifier: ^1.0.0\n    specifier: ^2.0.0\n    version: 1.0.0\n", 5},
		"a version 5 top-level dependency": {"lockfileVersion: 5.4\ndependencies:\n" +
			"  foo: 1.0.0\n  foo: 2.0.0\n", 4},
		"an entry's field": {"lockfileVersion: '9.0'\npackages:\n" + entry +
			"    resolution: {tarball: https://evil.example/foo.tgz}\n", 5},
		"a resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution:\n      integrity: " + integrityA + "\n      integrity: " + integrityA +
			"\n", 6},
		"an inline resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution: {tarball: https://a.example/f.tgz, tarball: https://b.example/f.tgz}\n", 4},
		// js-yaml refuses a repeated key in a resolution whether or not the scanner keeps it.
		"an unread resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution:\n      integrity: " + integrityA + "\n      extra: one\n      'extra': two\n", 7},
		"an unread inline resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + ", extra: one, \"extra\": two}\n", 4},
	} {
		t.Run(name, func(t *testing.T) {
			result := parsePnpm([]byte(testCase.data))
			if !result.Malformed || result.ErrorLine != testCase.line || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed at line %d", result, testCase.line)
			}
		})
	}
	// A document past the ones pnpm splits, which js-yaml refuses as more than one document, is
	// a form pnpm never writes, so the file is not modeled.
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a document marker after a key": {"lockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n", 2},
		"a third document": {"---\nlockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n" +
			"---\n", 5},
		"a second document after a marker that is not the first line": {"# lockfile\n---\n" +
			"lockfileVersion: '9.0'\n---\n", 4},
	} {
		if result := parsePnpm([]byte(testCase.data)); !unmodeled(result) || result.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, testCase.line)
		}
	}
}

// TestPnpmResolutionUnreadFieldOnce: a resolution field the scanner does not keep, written once,
// leaves the package listed, in block and inline form.
func TestPnpmResolutionUnreadFieldOnce(t *testing.T) {
	for name, resolution := range map[string]string{
		"block":  "    resolution:\n      integrity: " + integrityA + "\n      extra: one\n",
		"inline": "    resolution: {integrity: " + integrityA + ", extra: one}\n",
	} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + resolution +
			"  bar@1.0.0:\n" + resolution))
		if got.Malformed || len(got.Entries) != 2 {
			t.Errorf("%s: %+v, want foo and bar listed", name, got)
		}
	}
}

// TestPnpmResolutionKeyJsYamlResolvesIsUnmodeled: js-yaml keys a mapping by the string of its key
// once resolved (storeMappingPair in loader.js at 4.1.0), so `16` and `0x10` are one key, which it
// refuses as repeated, and `0x10` and `'0x10'` are two, which it reads. pnpm writes only field
// names in a resolution, so a plain key js-yaml may read as another type than a string, or the
// merge key `<<`, makes the file js_lockfile_form_unmodeled at its line, in block and inline
// form, and a quoted spelling of a field name is compared decoded.
func TestPnpmResolutionKeyJsYamlResolvesIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n"
	for name, test := range map[string]struct {
		resolution string
		line       int
	}{
		"inline, one key two spellings": {"    resolution: {tarball: https://example.org/foo.tgz, 16: a, 0x10: b}\n", 4},
		"inline, plain and quoted":      {"    resolution: {tarball: https://example.org/foo.tgz, 0x10: a, '0x10': b}\n", 4},
		"inline, merge key":             {"    resolution: {tarball: https://example.org/foo.tgz, <<: a}\n", 4},
		"inline, null key":              {"    resolution: {tarball: https://example.org/foo.tgz, ~: a}\n", 4},
		"block, one key two spellings":  {"    resolution:\n      tarball: https://example.org/foo.tgz\n      16: a\n      0x10: b\n", 6},
		"block, plain and quoted":       {"    resolution:\n      tarball: https://example.org/foo.tgz\n      0x10: a\n      '0x10': b\n", 6},
		"block, boolean key":            {"    resolution:\n      tarball: https://example.org/foo.tgz\n      true: a\n", 6},
	} {
		got := parsePnpm([]byte(head + test.resolution + "snapshots:\n  foo@1.0.0: {}\n"))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line %d", name, got, test.line)
		}
	}
	// A quoted key is a string, so one that reads as a number only plain is read once.
	for name, resolution := range map[string]string{
		"inline": "    resolution: {tarball: https://example.org/foo.tgz, '16': a}\n",
		"block":  "    resolution:\n      tarball: https://example.org/foo.tgz\n      \"0x10\": a\n",
	} {
		got := parsePnpm([]byte(head + resolution + "snapshots:\n  foo@1.0.0: {}\n"))
		if got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s quoted: %+v, want foo listed", name, got)
		}
	}
	// js-yaml refuses a `:` that starts a block mapping's line with no explicit key before it,
	// which pnpm never writes, so the file is not modeled.
	for name, resolution := range map[string]string{
		"resolution": "    resolution:\n      tarball: https://example.org/foo.tgz\n      : a\n",
		"entry":      "    resolution: {tarball: https://example.org/foo.tgz}\n    : a\n",
	} {
		if got := parsePnpm([]byte(head + resolution + "snapshots:\n  foo@1.0.0: {}\n")); !unmodeled(got) {
			t.Errorf("a colon-led line in the %s: %+v, want unmodeled", name, got)
		}
	}
	// js-yaml reads `{: 1}` with a null key, so an empty plain key is not compared with `""`.
	for name, resolution := range map[string]string{
		"null and empty": "    resolution: {tarball: https://example.org/foo.tgz, : 1, \"\": 2}\n",
		"null and null":  "    resolution: {tarball: https://example.org/foo.tgz, : 1, null: 2}\n",
		"true and True":  "    resolution: {tarball: https://example.org/foo.tgz, true: 1, True: 2}\n",
	} {
		if got := parsePnpm([]byte(head + resolution + "snapshots:\n  foo@1.0.0: {}\n")); !got.FormUnmodeled {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled", name, got)
		}
	}
	// A quoted spelling of a field name is the same key decoded.
	if got := parsePnpm([]byte(head + "    resolution: {tarball: https://example.org/foo.tgz, \"tarb\\x61ll\": b}\n")); !got.Malformed {
		t.Errorf("an escaped repeat: %+v, want malformed", got)
	}
}

// TestPnpmResolutionKeysAreCapped: a resolution's keys are checked for repeats up to
// maxRecordsPerFile in one mapping, as every other pnpm mapping's are, and past that the file is
// truncated, block or inline.
func TestPnpmResolutionKeysAreCapped(t *testing.T) {
	var inline, block strings.Builder
	for index := 0; index <= maxRecordsPerFile; index++ {
		fmt.Fprintf(&inline, ", k%d: 1", index)
		fmt.Fprintf(&block, "      k%d: 1\n", index)
	}
	for name, resolution := range map[string]string{
		"inline": "    resolution: {tarball: https://example.org/foo.tgz" + inline.String() + "}\n",
		"block":  "    resolution:\n      tarball: https://example.org/foo.tgz\n" + block.String(),
	} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + resolution))
		if got.Malformed || !got.Truncated || len(got.Entries) != 1 {
			t.Errorf("%s: malformed %v, truncated %v, %d entries, want foo listed and truncated",
				name, got.Malformed, got.Truncated, len(got.Entries))
		}
	}
	// A short resolution is read whole.
	if got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
		"    resolution:\n      tarball: https://example.org/foo.tgz\n      extra: 1\n")); got.Truncated || got.Malformed {
		t.Errorf("a short resolution: %+v, want it read whole", got)
	}
}

// TestPnpmExplicitValueIndicatorIsUnmodeled: js-yaml reads `: - a: 1` after an explicit key as a
// compact sequence and refuses `: : value`, forms neither writer emits, so the file is
// js_lockfile_form_unmodeled like `: ? key`.
func TestPnpmExplicitValueIndicatorIsUnmodeled(t *testing.T) {
	for name, value := range map[string]string{
		"sequence": "  : - a: 1\n", "bare dash": "  : -\n", "colon": "  : : val\n", "question": "  : ? a\n",
	} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n" + value +
			"    resolution: {integrity: " + integrityA + "}\n"))
		if !got.FormUnmodeled || got.ErrorLine != 3 || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line 3", name, got)
		}
	}
	// A value whose first field is a key with a dash in it is read.
	if got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : -x: 1\n" +
		"    resolution: {integrity: " + integrityA + "}\n")); got.Undecided || got.Malformed || len(got.Entries) != 1 {
		t.Errorf("a field starting with a dash: %+v, want foo listed", got)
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
		"  foo@1.0.0:\n" + resolution(integrityB) + "  shared@1.0.0:\n" + resolution(integrityA) +
		"snapshots:\n  cfg@1.0.0: {}\n  foo@1.0.0: {}\n  shared@1.0.0: {}\n"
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

// TestPnpmInlineResolutionMustBeAMapping: an inline resolution js-yaml refuses, such as a plain
// scalar with a `: ` in it, is malformed at its line, one js-yaml reads as a sequence or a
// scalar, which pnpm never writes, or a flow collection still open at the line's end, which
// js-yaml reads on over the next lines, is js_lockfile_form_unmodeled, and `{}` is an empty one.
func TestPnpmInlineResolutionMustBeAMapping(t *testing.T) {
	lock := func(resolution string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
	}
	if result := parsePnpm([]byte(lock("integrity: " + integrityA + "}"))); !unmodeled(result) || result.ErrorLine != 6 {
		t.Errorf("a plain scalar with a separator: %+v, want unmodeled at line 6", result)
	}
	for _, value := range []string{"[", "{integrity: " + integrityA} {
		if result := parsePnpm([]byte(lock(value))); !unmodeled(result) || result.ErrorLine != 6 {
			t.Errorf("%q: %+v, want unmodeled at line 6", value, result)
		}
	}
	for _, value := range []string{"[]", "[a, b]", "foo"} {
		if result := parsePnpm([]byte(lock(value))); !result.FormUnmodeled || result.Malformed || result.ErrorLine != 6 {
			t.Errorf("%q: %+v, want js_lockfile_form_unmodeled at line 6", value, result)
		}
	}
	if result := parsePnpm([]byte(lock("{}"))); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("{}: %+v, want one entry", result)
	}
}

// TestBunNullDependencyGroupIsNotModeled: Bun's writer writes a dependency group only as an object
// with a member, and no key in a workspace but its fields, so a null group, an empty one or another
// key makes the file not modeled.
func TestBunNullDependencyGroupIsNotModeled(t *testing.T) {
	for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		for _, value := range []string{"null", "{}"} {
			data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "` + group + `": ` + value + `}}, "packages": {}}`
			if result := parseBun([]byte(data)); !unmodeled(result) {
				t.Errorf("%s: %s: %+v, want not modeled", group, value, result)
			}
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "other": null, "dependencies": {"a": "^1.0.0"}}},
	  "packages": {"a": ["a@1.0.0", "", {}, "` + integrityA + `"]}}`
	if result := parseBun([]byte(data)); !unmodeled(result) {
		t.Errorf("another key: %+v, want not modeled", result)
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

// TestYarnUnclosedQuotedFieldIsUnmodeled: js-yaml reads a quoted value that does not close on its
// line across the next lines, which the scan does not follow, so a Berry field read with one is
// unmodeled at its line, and Yarn 1's writer never writes one, so a Classic one is unmodeled there.
func TestYarnUnclosedQuotedFieldIsUnmodeled(t *testing.T) {
	berry := func(version string) string {
		return "__metadata:\n  version: 8\n\n\"foo@npm:^1.0.0\":\n  version: " + version +
			"\n  resolution: \"foo@npm:1.0.0\"\n"
	}
	classic := func(resolved string) string {
		return "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved " + resolved + "\n"
	}
	for name, data := range map[string]string{
		"Berry, double": berry(`"1.0.0`), "Berry, single": berry(`'1.0.0`),
	} {
		if result := parseYarn([]byte(data)); !result.FormUnmodeled || result.ErrorLine != 5 {
			t.Errorf("%s: %+v, want unmodeled at line 5", name, result)
		}
	}
	unclosed := classic(`"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz`)
	if result := parseYarn([]byte(unclosed)); !result.FormUnmodeled || result.ErrorLine != 5 {
		t.Errorf("Classic: %+v, want unmodeled at line 5", result)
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
			classicEntry(`foo@^1.0.0`, "1.1.0"), []string{"foo@1.1.0 -/- remote registry.yarnpkg.com -"}},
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
// has its snapshots skipped, so its dependency lines use no name budget. The importer's name and
// maxRecordsPerFile dependencies would spend it. They are split between two snapshots, so the
// keys held at once, which a snapshot gives back when the next one starts, stay under the repeat
// check's cap.
func TestPnpmSetupSnapshotsNeedASetupRoot(t *testing.T) {
	var data strings.Builder
	data.WriteString("---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\nsnapshots:\n")
	for index := range maxRecordsPerFile {
		if index%(maxRecordsPerFile/2) == 0 {
			data.WriteString("  a@1.0.0(p" + strconv.Itoa(index) + "):\n    dependencies:\n")
		}
		data.WriteString("      d" + strconv.Itoa(index) + ": 1.0.0\n")
	}
	// A second document makes the first pnpm 11's setup document, as a single document after a
	// leading `---` is the lockfile's.
	data.WriteString("---\nlockfileVersion: '9.0'\n")
	result := parsePnpm([]byte(data.String()))
	clean(t, result)
	if got := briefs(result); len(got) != 1 {
		t.Errorf("entries = %q, want the setup document's a", got)
	}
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
// close on its line, which js-yaml reads on over the next lines, is js_lockfile_form_unmodeled,
// and a comma inside a closed quoted value and an apostrophe in a plain value are still read.
func TestPnpmInlineResolutionQuoteMustClose(t *testing.T) {
	lock := func(resolution string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
	}
	for _, value := range []string{"{tarball: 'file:foo.tgz}", `{tarball: "file:foo.tgz}`,
		"{integrity: " + integrityA + ", tarball: 'file:a, b.tgz}"} {
		if result := parsePnpm([]byte(lock(value))); !unmodeled(result) || result.ErrorLine != 6 {
			t.Errorf("%q: %+v, want unmodeled at line 6", value, result)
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
			"      pnpm:\n        specifier: 11.0.0\n        version: 11.0.0\npackages:\n  pnpm@11.0.0:\n" + resolution +
			"snapshots:\n  pnpm@11.0.0: {}\n",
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
	for _, version := range []string{"5", "5.1", "5.2", "5.3", "5.4", "'6.0'", "'6.1'", "'9.0'"} {
		if result := parsePnpm([]byte(lock(version))); result.Unsupported || result.Malformed || result.FormUnmodeled {
			t.Errorf("%s: %+v, want read", version, result)
		}
	}
	for _, version := range []string{"'5.5'", "'5.0'", "'6.2'", "'7.0'", "7.0", "'9.1'", "'13.0'", "13.0"} {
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
	before := "foo: bar\n\tbaz: 1\nlockfileVersion: '13.0'\n" + packages
	if result := parsePnpm([]byte(before)); !result.Malformed {
		t.Errorf("a tab before the version: %+v, want malformed", result)
	}
	// js-yaml refuses a tab-led first line as text after the document, not for the tab.
	first := "\tfoo: bar\nlockfileVersion: '13.0'\n" + packages
	if result := parsePnpm([]byte(first)); !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("a tab on the first line: %+v, want unmodeled at line 1", result)
	}
}

// TestPnpmJSONDocumentIsAnUnsupportedVersion: pnpm 12's 13.0 document is JSON (next_format.rs at
// v12.30.1), alone or after the YAML setup document, so it is an unsupported version and not a form
// pnpm never writes. A document that declares a version this table reads, or that does not start
// with the two lines pnpm writes, stays unmodeled.
func TestPnpmJSONDocumentIsAnUnsupportedVersion(t *testing.T) {
	document := "{\n\t\"lockfileVersion\": \"13.0\",\n\n\t\"settings\": {\n\t\t\"autoInstallPeers\": true,\n\t},\n\n" +
		"\t\"projects\": {\n\t\t\".\": {},\n\t},\n}\n"
	setup := "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages: {}\n\nsnapshots: {}\n\n---\n"
	for name, lock := range map[string]string{
		"alone":                    document,
		"after the setup document": setup + document,
		"CR LF":                    strings.ReplaceAll(document, "\n", "\r\n"),
	} {
		if result := parsePnpm([]byte(lock)); !result.Unsupported || unmodeled(result) || result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported with no entries", name, result)
		}
	}
	for name, lock := range map[string]string{
		"a version that is read": strings.Replace(document, "13.0", "9.0", 1),
		"on one line":            "{\"lockfileVersion\": \"13.0\"}\n",
		"after a key":            "lockfileVersion: '9.0'\n" + document,
	} {
		if result := parsePnpm([]byte(lock)); !unmodeled(result) || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled with no entries", name, result)
		}
	}
	if result := parsePnpm([]byte("lockfileVersion: 5.4-inlineSpecifiers\npackages: {}\n")); !result.Unsupported {
		t.Errorf("inline specifiers: %+v, want unsupported", result)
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
	// A stray colon, and a key with no `:` line after it, are not modeled.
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
		if result := parsePnpm([]byte(data)); result.Malformed || !result.FormUnmodeled || result.Undecided {
			t.Errorf("%s: %+v, want unmodeled", name, result)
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
	// The lockfile document has a snapshot of hook and no `packages:` entry for it.
	if result.Dropped != 1 {
		t.Errorf("%d dropped, want hook counted in the lockfile document", result.Dropped)
	}
	result.Dropped = 0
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

// TestParsePnpmGitHttpsHostTakesGitRules: a pnpm git resolution's https repository is fetched by
// git, which reads a host as an address only when every label is a number, so a host whose last
// label reads as a number under the WHATWG rule, such as build.0xabc, is still reported.
func TestParsePnpmGitHttpsHostTakesGitRules(t *testing.T) {
	commit := "0123456789abcdef0123456789abcdef01234567"
	result := parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  tool@git+https://build.0xabc/o/r.git#" + commit + ":\n" +
		"    resolution: {type: git, repo: https://build.0xabc/o/r.git, commit: " + commit + "}\n" +
		"    name: tool\n    version: 1.0.0\n"))
	clean(t, result)
	if len(result.Entries) != 1 || result.Entries[0].Host != "build.0xabc" || result.DroppedValues != 0 {
		t.Errorf("entries = %+v, dropped values %d, want build.0xabc and none dropped", result.Entries,
			result.DroppedValues)
	}
}

// TestAYamlEscapePastUnicodeDecodesAsJsYamlDoes: js-yaml keeps the low 16 bits of a \U escape of
// 0x80000000 or more (charFromCodepoint in loader.js at 4.1.0), so "\U80000072esolution" is the
// key resolution, whose tarball host is reported, and "\U80000061@1.0.0" repeats a@1.0.0.
func TestAYamlEscapePastUnicodeDecodesAsJsYamlDoes(t *testing.T) {
	result := parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n" +
		"    \"\\U80000072esolution\": {tarball: https://evil.example/a.tgz}\n"))
	if len(result.Entries) != 1 || result.Entries[0].Host != "evil.example" {
		t.Errorf("entries = %+v, want a@1.0.0 from evil.example", result.Entries)
	}
	repeated := parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n\n  \"\\U80000061@1.0.0\":\n" +
		"    resolution: {integrity: " + integrityA + "}\n"))
	if !repeated.Malformed || len(repeated.Entries) != 0 {
		t.Errorf("repeat: %+v, want malformed", repeated)
	}
}

// TestAnEscapeJsYamlRefusesIsMalformed: js-yaml 3.14.1 and 4.1.0 throw for a double-quoted escape
// outside the ones YAML defines (readDoubleQuotedScalar in loader.js), in a field, a header, a
// dependency range, a pnpm key or a flow mapping value, so the file is malformed.
func TestAnEscapeJsYamlRefusesIsMalformed(t *testing.T) {
	berry := func(field, dependency string) string {
		return "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: " + field + "\n  resolution: \"a@npm:1.0.0\"\n" +
			"  dependencies:\n    left-pad: " + dependency + "\n\n\"b@npm:^2\":\n  version: 2.0.0\n  resolution: \"b@npm:2.0.0\"\n"
	}
	for name, data := range map[string]string{
		"field":   berry(`"1.0.0\q"`, `"npm:^1"`),
		"range":   berry(`"1.0.0"`, `"npm:^1\q"`),
		"header":  "__metadata:\n  version: 8\n\n\"a@npm:^1\\q\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
		"bad hex": berry(`"1.0.0\xZZ"`, `"npm:^1"`),
	} {
		if result := parseYarn([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	// Any Berry field and any pnpm value, key or list item is checked, not only those read.
	for name, data := range map[string]string{
		"Berry languageName": "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  languageName: \"node\\q\"\n",
		"Berry metadata":     "__metadata:\n  version: 8\n  cacheKey: \"10\\q\"\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
	} {
		if result := parseYarn([]byte(data)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	for name, data := range map[string]string{
		"pnpm block value":  "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution:\n      integrity: \"sha512-\\q\"\n",
		"pnpm snapshot key": "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\nsnapshots:\n\n  \"a@1.0.0\\q\": {}\n",
	} {
		if result := parsePnpm([]byte(data)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	// js-yaml decodes YAML's own escapes, so a version written with one is read.
	decoded := parseYarn([]byte("__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: \"\\x31.0.0\"\n  resolution: \"a@npm:1.0.0\"\n"))
	if got := briefs(decoded); len(got) != 1 || got[0] != "a@1.0.0 -/- remote - -" {
		t.Errorf("a version with a YAML escape = %q, want a@1.0.0", got)
	}
	if result := parseYarn([]byte(berry(`"1.0.0"`, `"npm:^1\x41"`))); result.Malformed {
		t.Errorf("a defined escape: %+v, want it read", result)
	}
	pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: \"sha512-\\q\"}\n\n" +
		"  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	if result := parsePnpm([]byte(pnpm)); !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("pnpm flow value: %+v, want malformed", result)
	}
	key := "lockfileVersion: '9.0'\n\npackages:\n\n  \"a@1.0.0\\q\":\n    resolution: {integrity: " + integrityA + "}\n"
	if result := parsePnpm([]byte(key)); !result.Malformed {
		t.Errorf("pnpm key: %+v, want malformed", result)
	}
}

// TestABadEscapeAfterACommentOrPropertySignIsMalformed: a ` #`, `&`, `*` or `!` inside a
// double-quoted scalar before an escape js-yaml refuses is the scalar's text, so the comment scan
// neither cuts the escape off nor reads an anchor, and the file is malformed, as js-yaml throws
// "unknown escape sequence" (readDoubleQuotedScalar in loader.js at 3.14.1 and 4.1.0).
func TestABadEscapeAfterACommentOrPropertySignIsMalformed(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for _, value := range []string{`"hello #note \z"`, `"hello: &a \z"`, `"hello *a \z"`, `"hello !a \z"`} {
		for name, result := range map[string]parseResult{
			"pnpm":            parsePnpm([]byte(pnpm + "    extra: " + value + "\n")),
			".yarn-state.yml": parseYarnState([]byte(state + "  extra: " + value + "\n")),
			".modules.yaml":   parsePnpmModules([]byte("layoutVersion: 5\nextra: " + value + "\n")),
		} {
			if !result.Malformed || result.FormUnmodeled || len(result.Entries) != 0 {
				t.Errorf("%s %s: %+v, want malformed", name, value, result)
			}
		}
	}
	// A quoted scalar still open at the line's end, which js-yaml reads on over the next line,
	// stays unmodeled.
	if result := parsePnpm([]byte(pnpm + "    extra: \"hello #note\n")); !result.FormUnmodeled {
		t.Errorf("open scalar: %+v, want unmodeled", result)
	}
}

// TestALoneCarriageReturnIsALineBreak: js-yaml 3.14.1 and 4.1.0, and the fork pnpm uses, end a
// line at a CR not followed by a LF (is_EOL and readLineBreak in loader.js), so the YAML files
// are read so too. Yarn 1's lexer ends a comment only at a LF and keeps a CR in a string, and reads
// the file with js-yaml when its parser fails, so a Classic yarn.lock with a lone CR, which Yarn
// can read, is unmodeled rather than guessed or malformed.
func TestALoneCarriageReturnIsALineBreak(t *testing.T) {
	pnpm := parsePnpm([]byte("lockfileVersion: '9.0'\r\rpackages:\r\r  a@1.0.0:\r    resolution: {integrity: " +
		integrityA + "}\r  # comment\r  b@2.0.0:\r    resolution: {integrity: " + integrityB + "}\n"))
	clean(t, pnpm)
	if got := briefs(pnpm); len(got) != 2 {
		t.Errorf("pnpm entries = %q, want a and b", got)
	}
	berry := parseYarn([]byte("# c\r__metadata:\r  version: 8\r\r\"a@npm:^1.0.0\":\r  version: 1.0.0\r" +
		"  resolution: \"a@npm:1.0.0\"\r  # c\r\"b@npm:^1.0.0\":\r  version: 1.0.0\r  resolution: \"b@npm:1.0.0\"\r"))
	clean(t, berry)
	if got := briefs(berry); len(got) != 2 {
		t.Errorf("Berry entries = %q, want a and b", got)
	}
	for _, data := range []string{"# yarn lockfile v1\n\n# c\ra@^1:\n  version \"1.0.0\"\n",
		"# yarn lockfile v1\n\na@^1:\n  version \"1.\r0.0\"\n"} {
		if classic := parseYarn([]byte(data)); !classic.FormUnmodeled || len(classic.Entries) != 0 {
			t.Errorf("Classic result = %+v, want unmodeled", classic)
		}
	}
	// readPlainScalar ends a line at a CR alone too, and continues the scalar only on a line
	// indented at least as far, so a value split by one with the rest at column 0 is refused.
	split := parseYarn([]byte("__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n  languageName: foo\rbar\n\"b@npm:^2\":\n  version: 2.0.0\n" +
		"  resolution: \"b@npm:2.0.0\"\n"))
	if !split.FormUnmodeled {
		t.Errorf("a plain value split by a CR: %+v, want unmodeled", split)
	}
	// Yarn never writes a CR alone, so a Classic file with one anywhere, where Yarn 1 reads it as a
	// line break, after a string or a comment, or by its js-yaml fallback, is unmodeled at its
	// line. So is a file with the marker after a blank line or a byte order mark, or after its
	// content, which Berry's js-yaml reads (LEGACY_REGEXP in syml.ts at @yarnpkg/cli/4.9.2).
	for data, line := range map[string]int{
		"# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc\"\r":          5,
		"# yarn lockfile v1\n\nfoo@^1:\r  version \"1.0.0\"\n":                                                                         3,
		"# yarn lockfile v1\n\nfoo@^1:\n  version \"1.0.0\"\n  extra \"x\"#note\rbar@^2:\n":                                            5,
		"# yarn lockfile v1\n\nfoo@^1:\n  version \"1.0.0\"\r# comment\rbar@^2:\n":                                                     4,
		"# yarn lockfile v1\n\n\r# note\ra@^1:\n":                                                                                      3,
		"# yarn lockfile v1\n\nfoo@^1:\n  version \"1.0.0\"\r":                                                                         4,
		"  __metadata:\n    version: 8\n  \"a@npm:^1\":\n    version: 1.0.0\r    resolution: \"a@npm:1.0.0\"\n# yarn lockfile v1\n":    4,
		"\n# yarn lockfile v1\n{\"__metadata\":{\"version\":8},\"a@npm:^1\":{\"version\":\"1.0.0\",\"resolution\":\"a@npm:1.0.0\"}}\r": 3,
		"\xef\xbb\xbf# yarn lockfile v1\n{\"__metadata\":{\"version\":8}}\r":                                                           2,
		"\n# yarn lockfile v1\n\"a@npm:^1\": \"x\" __metadata:\r  version: 8\n":                                                        3,
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled || got.ErrorLine != line ||
			len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled at line %d", data, got, line)
		}
	}
	crlf := parseYarn([]byte("# yarn lockfile v1\r\n\r\nfoo@^1:\r\n  version \"1.0.0\"\r\n"))
	clean(t, crlf)
	if got := briefs(crlf); len(got) != 1 {
		t.Errorf("Classic CR LF entries = %q, want foo", got)
	}
}

// TestParseYarnBerryHeaderSplitsAtEachComma: Berry splits a key at each comma with any spaces
// around it, so descriptors written without a space are two. Spaces before a comma can end the
// range a workspace declares, so that descriptor is kept both with them and without.
func TestParseYarnBerryHeaderSplitsAtEachComma(t *testing.T) {
	for header, want := range map[string][]yarnDeclaration{
		`"a@npm:1.0.0,b@npm:^1.0.0"`: {{descriptor: "a@1.0.0"}, {descriptor: "b@^1.0.0"}},
		`"a@npm:1.0.0 , b@npm:^1.0.0"`: {{descriptor: "a@1.0.0"}, {descriptor: "a@1.0.0 "},
			{descriptor: "b@^1.0.0"}},
	} {
		var budget recordBudget
		entry := yarnHeader(header, &budget)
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
		if result := parseYarn([]byte(lockfile(dependency))); !result.FormUnmodeled || result.ErrorLine != 8 {
			t.Errorf("%s: %+v, want unmodeled at line 8", dependency, result)
		}
	}
}

// TestParseBunOptionalPeersMustBeStrings: Bun's writer writes a workspace's optionalPeers as an
// array of strings, so any other value, null included, makes the file not modeled, and an array of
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
		`, "optionalPeers": [1]`, `, "optionalPeers": [null]`, `, "optionalPeers": []`} {
		if result := parseBun([]byte(lockfile(optionalPeers))); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", optionalPeers, result)
		}
	}
}

// TestParseNPMResolvedFalse: npm 6 writes `"resolved": false` for some packages (npm/cli issue
// 1138), which records no location, so the package is listed without one, and in version 1 its
// nested dependencies are read. npm 7 and later write `resolved` in `packages` as a string, or as
// a value JavaScript reads as true that npm 7 to 10 copy from a package.json's `_resolved`
// (metaFromNode in arborist's shrinkwrap.js at v10.9.4), so `true` there is listed with no
// location and counted in values_dropped, and `false` or `0` is not modeled.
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
	for _, value := range []string{"false", "0"} {
		if result := parseNPM([]byte(strings.Replace(v3, "false", value, 1))); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("v3, resolved %s: %+v, want not modeled at line 1", value, result)
		}
	}
	result = parseNPM([]byte(strings.Replace(v3, "false", "true", 1)))
	want = []string{"foo@1.0.0 direct_root/prod - - -"}
	if got := briefs(result); result.FormUnmodeled || result.DroppedValues != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("v3, resolved true: %q, %+v, want %q and one dropped value", got, result, want)
	}
}

// TestParseNPMLinkToTheProjectRoot: arborist writes a dependency on the root package as a link
// whose resolved is the empty path, the project itself, which is skipped without a count, as a link
// to a workspace member is. A link with no resolved, which npm does not write, is not modeled.
func TestParseNPMLinkToTheProjectRoot(t *testing.T) {
	data := `{"lockfileVersion":3,"packages":{"":{"name":"root-pkg","version":"1.0.0","workspaces":["packages/*"]},` +
		`"node_modules/root-pkg":{"resolved":"","link":true},"node_modules/x":{"version":"1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"x@1.0.0 indirect/prod - - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if result := parseNPM([]byte(strings.Replace(data, `"resolved":"",`, "", 1))); !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("no resolved: %+v, want not modeled at line 1", result)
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
// the cap is still js_lockfile_form_unmodeled.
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
	if !result.FormUnmodeled {
		t.Errorf("open key in snapshots: %+v, want unmodeled", result)
	}
}

// TestParsePnpmQuotedResolutionIsUnmodeled: a quoted resolution is a string, which js-yaml does
// not read as a mapping and pnpm never writes, so the file is js_lockfile_form_unmodeled.
func TestParsePnpmQuotedResolutionIsUnmodeled(t *testing.T) {
	for _, resolution := range []string{`""`, `"{integrity: ` + integrityA + `}"`, `'{integrity: ` + integrityA + `}'`} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
		if result := parsePnpm([]byte(data)); !result.FormUnmodeled || result.Malformed || result.ErrorLine != 6 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line 6", resolution, result)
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
// exclusions that expand into it or into a pattern with a wildcard, so the match work grows with the
// number of exact exclusions and inclusions rather than with their product, and 19,990 of each are
// read with the file not truncated.
func TestNPMManyExactExclusionsAreIndexed(t *testing.T) {
	patterns := func(size int) string {
		var patterns []string
		for index := range size {
			patterns = append(patterns, `"!e`+strconv.Itoa(index)+`"`)
		}
		for index := range size {
			patterns = append(patterns, `"i`+strconv.Itoa(index)+`"`)
		}
		return "[" + strings.Join(patterns, ",") + `, "!i1", "e5", "!x*"]`
	}
	// As within compares allocation, four times the patterns may cost at most ten times the match
	// work, where checking every inclusion against every exclusion costs sixteen times.
	work := func(size int) int64 {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns(size)), &budget)
		if workspaces.limit != 0 {
			t.Errorf("%d patterns of each kind reached the bound %d", size, workspaces.limit)
		}
		return workspaces.work
	}
	if floor, small, large := int64(64<<10), work(1000), work(4000); max(large, floor) > 10*max(small, floor) {
		t.Errorf("1000 patterns of each kind cost %d match work and 4000 cost %d, more than linear",
			small, large)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ` + patterns(19990) +
		`}, "node_modules/a": {"version": "1.0.0"}}}`
	start := time.Now()
	result := parseNPM([]byte(data))
	if elapsed := time.Since(start); elapsed > hangLimit {
		t.Errorf("parse took %v", elapsed)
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

// TestQuoteChecksSkipLeadingSpaces: js-yaml reads a value after any number of spaces, so a quoted
// pnpm resolution is unmodeled and an unclosed Berry value is refused however many spaces come before it, and
// Classic's writer puts one space there, so two are unmodeled.
func TestQuoteChecksSkipLeadingSpaces(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution:  \"{integrity: " + integrityA + "}\"\n"
	if result := parsePnpm([]byte(pnpm)); !result.FormUnmodeled || result.Malformed || result.ErrorLine != 6 {
		t.Errorf("pnpm: %+v, want js_lockfile_form_unmodeled at line 6", result)
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version:  \"1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	if result := parseYarn([]byte(berry)); !result.FormUnmodeled || result.ErrorLine != 5 {
		t.Errorf("berry: %+v, want unmodeled at line 5", result)
	}
	classic := "# yarn lockfile v1\n\n\na@^1.0.0:\n  version  \"1.0.0\n"
	if result := parseYarn([]byte(classic)); !result.FormUnmodeled || result.ErrorLine != 5 {
		t.Errorf("classic: %+v, want unmodeled at line 5", result)
	}
	dependency := "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
		"  resolution: \"app@workspace:.\"\n  dependencies:\n    a:  \"npm:^1.0.0\n"
	if result := parseYarn([]byte(dependency)); !result.FormUnmodeled || result.ErrorLine != 8 {
		t.Errorf("berry dependency: %+v, want unmodeled at line 8", result)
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
// the exclusions later patterns visit, so wildcard exclusions, each cancelled by the exact path
// after it, are visited a number of times linear in their count, which four times the patterns
// multiplies by four where revisiting every cancelled one multiplies it by sixteen, and 19,990 of
// them are read. An exclusion not cancelled still applies, in its order.
func TestNPMCancelledGlobExclusionsAreNotRevisited(t *testing.T) {
	patterns := func(size int) string {
		var patterns []string
		for index := range size {
			prefix := "p" + strconv.Itoa(index)
			patterns = append(patterns, `"!`+prefix+`*"`, `"`+prefix+`"`)
		}
		return "[" + strings.Join(patterns, ",") + "]"
	}
	visited := func(size int) int64 {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns(size)), &budget)
		if workspaces.limit != 0 {
			t.Errorf("%d pairs reached the bound %d", size, workspaces.limit)
		}
		return workspaces.visited
	}
	if small, large := visited(1000), visited(4000); small == 0 || large > 8*small {
		t.Errorf("1000 pairs visited %d exclusions and 4000 visited %d, want a nonzero linear count", small, large)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ` + patterns(19990) +
		`}, "node_modules/a": {"version": "1.0.0"}}}`
	start := time.Now()
	result := parseNPM([]byte(data))
	if elapsed := time.Since(start); elapsed > hangLimit {
		t.Errorf("parse took %v", elapsed)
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

// TestBunVersionlessEntryWithoutMetadataIsNotModeled: Bun's writer writes a git, tarball, path or
// root entry with an object as its second element, so one without is not modeled, and a workspace
// member, which has none, and a well-formed path entry are skipped uncounted.
func TestBunVersionlessEntryWithoutMetadataIsNotModeled(t *testing.T) {
	for entry, read := range map[string]bool{
		`["a@file:../a", false]`: false, `["a@file:../a"]`: false, `["a@github:o/r#abc"]`: false,
		`["a@https://example.com/a.tgz", "x"]`: false, `["a@file:../a", {}]`: true,
		`["a@workspace:packages/a"]`: true, `["a@github:o/r#abc", {}, "o-r-abc"]`: true,
	} {
		// A workspace entry names a member, which Bun's reader refuses the file without.
		member := ""
		if strings.Contains(entry, "@workspace:") {
			member = `, "packages/a": {"name": "a"}`
		}
		data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app"}` + member + `}, "packages": {"a": ` + entry + `}}`
		result := parseBun([]byte(data))
		if read && (result.Malformed || result.FormUnmodeled || result.Dropped != 0 || len(result.Entries) != 0) {
			t.Errorf("%s: %+v, want skipped uncounted", entry, result)
		}
		if !read && (!unmodeled(result) || result.ErrorLine != 1) {
			t.Errorf("%s: %+v, want not modeled at line 1", entry, result)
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

// TestPnpmResolutionWithoutAColonIsUnmodeled: js-yaml reads a bare `resolution` line as a plain
// scalar, which ends at the `: ` of the deeper line after it, and refuses that line, which pnpm
// never writes, so the file is not modeled there rather than the line read as the start of a
// mapping, and `resolution:` followed by an indented mapping is still read.
func TestPnpmResolutionWithoutAColonIsUnmodeled(t *testing.T) {
	bare := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution\n      integrity: " + integrityA + "\n"
	if result := parsePnpm([]byte(bare)); !unmodeled(result) || result.ErrorLine != 6 {
		t.Errorf("bare resolution: %+v, want unmodeled at line 6", result)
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
// written `'key':value` makes a Berry yarn.lock malformed at its line, and pnpm-lock.yaml, which
// pnpm never writes so, not modeled there, and the same lines with a space are read.
func TestQuotedKeyNeedsASpaceAfterItsColon(t *testing.T) {
	pnpm := func(field string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    " + field + "\n"
	}
	for _, field := range []string{`'resolution':"{integrity: ` + integrityA + `}"`,
		`'resolution':{integrity: ` + integrityA + `}`, `'version':1.0.0`} {
		if result := parsePnpm([]byte(pnpm(field))); !unmodeled(result) || result.ErrorLine != 6 {
			t.Errorf("pnpm %s: %+v, want unmodeled at line 6", field, result)
		}
	}
	nested := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution:\n      'integrity':" + integrityA + "\n"
	if result := parsePnpm([]byte(nested)); !unmodeled(result) || result.ErrorLine != 7 {
		t.Errorf("pnpm nested: %+v, want unmodeled at line 7", result)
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
		if result := parseYarn([]byte(berry(dependency))); !result.FormUnmodeled || result.ErrorLine != 8 {
			t.Errorf("berry %s: %+v, want unmodeled at line 8", dependency, result)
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
// quoted key that does not close is not a key, in pnpm-lock.yaml, where js-yaml may read it on
// over the next lines, so the file is js_lockfile_form_unmodeled, and in a Berry dependency.
func TestKeySeparatorTabAndUnclosedQuotedKey(t *testing.T) {
	pnpm := func(field string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    " + field + "\n"
	}
	for _, field := range []string{"'version: 1.0.0", "'resolution:\t{integrity: " + integrityA + "}"} {
		if result := parsePnpm([]byte(pnpm(field))); !unmodeled(result) || result.ErrorLine != 6 {
			t.Errorf("pnpm %q: %+v, want unmodeled at line 6", field, result)
		}
	}
	// A quoted resolution is a string js-yaml reads, which pnpm never writes.
	for _, field := range []string{"'resolution':\t\"{integrity: " + integrityA + "}\"",
		"resolution:\t\"{integrity: " + integrityA + "}\""} {
		if result := parsePnpm([]byte(pnpm(field))); !result.FormUnmodeled || result.Malformed || result.ErrorLine != 6 {
			t.Errorf("pnpm %q: %+v, want js_lockfile_form_unmodeled at line 6", field, result)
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
		if result := parseYarn([]byte(berry(dependency))); !result.FormUnmodeled || result.ErrorLine != 8 {
			t.Errorf("berry %q: %+v, want unmodeled at line 8", dependency, result)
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

// TestNPMRepeatedKeysAreNotModeled: npm writes each key once, so a second `dependencies` map in a
// project entry, a name a version 1 level repeats, or a map of another type before its repeat,
// makes the file not modeled at its line. The form check compares the first maxRecordsPerFile
// members of an object, and a name repeated after them can replace one already read, so the file
// is truncated rather than read as complete.
func TestNPMRepeatedKeysAreNotModeled(t *testing.T) {
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"a repeated dependency map": {`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0"},
	  "dependencies": {}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "dev": true}}}`, 2},
		"a map of another type first": {`{"lockfileVersion": 3, "packages": {"": {"dependencies": "x", "dependencies": {"a": "1.0.0"}},
	  "node_modules/a": {"version": "1.0.0"}}}`, 1},
		"a repeated version 1 name": {`{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}, "b": {"version": "1.0.0"},
	  "a": {"version": "2.0.0"}}}`, 2},
	} {
		if result := parseNPM([]byte(test.data)); !unmodeled(result) || result.ErrorLine != test.line {
			t.Errorf("%s: %+v, want not modeled at line %d", name, result, test.line)
		}
	}
	var long strings.Builder
	long.WriteString(`{"lockfileVersion": 1, "dependencies": {`)
	for index := range maxRecordsPerFile - 1 {
		long.WriteString(`"a` + strconv.Itoa(index) + `": {"version": "1.0.0"},`)
	}
	long.WriteString(`"b": {"version": "1.0.0"}, "a0": {"version": "2.0.0"}}}`)
	result := parseNPM([]byte(long.String()))
	if !result.Truncated || !result.RecordCapReached || result.Malformed || result.FormUnmodeled {
		t.Errorf("a repeat past the compared members: %+v, want truncated", result)
	}
}

// TestPatchedColumn: each format marks a package its package manager patched as 1 and keeps the
// kind and host of the bytes it patched, marks any other package 0, and refuses a patch record its
// package manager's reader refuses.
func TestPatchedColumn(t *testing.T) {
	type want struct{ brief, patched string }
	check := func(t *testing.T, result parseResult, wants []want) {
		t.Helper()
		var got []want
		for _, entry := range result.Entries {
			got = append(got, want{brief(entry), entry.Patched})
		}
		if !reflect.DeepEqual(got, wants) {
			t.Errorf("entries = %q, want %q", got, wants)
		}
	}
	t.Run("npm version 4", func(t *testing.T) {
		data := `{"lockfileVersion": 4, "packages": {"": {"dependencies": {"a": "1.0.0", "b": "1.0.0"}},
		  "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
		    "integrity": "` + integrityA + `", "patched": {"path": "patches/a.patch", "integrity": "` + integrityB + `"}},
		  "node_modules/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
		    "integrity": "` + integrityB + `"}}}`
		// npm 11 installs from a regular lockfile without the patch, and npm 12's
		// --package-lock-only writes the hidden lockfile without patching, so the record is
		// unknown in both.
		result := parseNPM([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 direct_root/prod remote registry.npmjs.org ++", ""},
			{"b@1.0.0 direct_root/prod remote registry.npmjs.org ++", "0"}})
		// npm writes the hidden lockfile without the project entry (Shrinkwrap.commit in
		// shrinkwrap.js at v12.2.3), so no row has a relationship there.
		hidden := strings.Replace(data, `"": {"dependencies": {"a": "1.0.0", "b": "1.0.0"}},`, "", 1)
		result = parseNPMPatched([]byte(hidden))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/prod remote registry.npmjs.org ++", ""},
			{"b@1.0.0 -/prod remote registry.npmjs.org ++", "0"}})
	})
	t.Run("npm version 4 link", func(t *testing.T) {
		// npm writes a link as `{resolved, link}` and never patches one, so a link with a
		// `patched` record is not modeled.
		data := `{"lockfileVersion": 4, "packages": {"": {"dependencies": {"local": "file:vendor/local"}},
		  "vendor/local": {"name": "local", "version": "1.0.0"},
		  "node_modules/local": {"link": true, "resolved": "vendor/local",
		    "patched": {"path": "patches/local.patch", "integrity": "` + integrityB + `"}}}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 3 {
			t.Errorf("result = %+v, want not modeled at line 3", result)
		}
	})
	t.Run("npm version 1", func(t *testing.T) {
		data := `{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}}`
		check(t, parseNPM([]byte(data)), []want{{"a@1.0.0 -/prod - - -", "0"}})
	})
	t.Run("Yarn Classic", func(t *testing.T) {
		data := "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n"
		check(t, parseYarn([]byte(data)), []want{{"a@1.0.0 -/- remote registry.yarnpkg.com -", "0"}})
	})
	t.Run("Yarn Berry", func(t *testing.T) {
		archive := "a@patch:a@npm%3A1.0.0%3A%3A__archiveUrl=https%253A%252F%252Fmirror.example.com%252Fa.tgz#./a.patch::locator=w%40workspace%3A.&version=1.0.0&hash=111"
		gitPatch := "g@patch:g@https%3A%2F%2Fgithub.com%2Fo%2Fg.git%23commit=abc#./g.patch::locator=w%40workspace%3A.&version=2.0.0&hash=222"
		builtin := "typescript@patch:typescript@npm%3A5.3.3#optional!builtin<compat/typescript>::locator=w%40workspace%3A.&version=5.3.3&hash=e012d7"
		data := "__metadata:\n  version: 8\n\n" +
			"\"" + archive + "\":\n  version: 1.0.0\n  resolution: \"" + archive + "\"\n\n" +
			"\"" + gitPatch + "\":\n  version: 2.0.0\n  resolution: \"" + gitPatch + "\"\n\n" +
			"\"typescript@npm:5.3.3\":\n  version: 5.3.3\n  resolution: \"typescript@npm:5.3.3\"\n\n" +
			"\"" + builtin + "\":\n  version: 5.3.3\n  resolution: \"" + builtin + "\"\n"
		result := parseYarn([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/- remote mirror.example.com -", "1"},
			{"g@2.0.0 -/- git github.com -", ""}, {"typescript@5.3.3 -/- remote - -", "0"},
			{"typescript@5.3.3 -/- remote - -", ""}})
	})
	t.Run("Yarn Berry optional and nested patches", func(t *testing.T) {
		// The outer locator of nested is an optional patch of a required patch of a git locator,
		// and deep is nine patch locators of an npm locator, one more than are unwrapped.
		nested := "n@patch:n@patch%3An@https%253A%252F%252Fgithub.com%252Fo%252Fn.git%2523commit=abc%23./n.patch%3A%3Alocator%3Dw%2540workspace%253A.%26version=1.0.0&hash=1#optional!./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=2"
		encode := strings.NewReplacer("%", "%25", ":", "%3A", "#", "%23")
		deep := "d@npm:1.0.0"
		for range 9 {
			deep = "d@patch:" + encode.Replace(deep) + "#./d.patch"
		}
		// A version picks the Yarn majors that write it: 3 Yarn 2, 4 Yarn 2 or 3.0, 5 and 6 Yarn 3,
		// 7 and later Yarn 4. Where the majors that may have written the file disagree, NULL.
		for name, test := range map[string]struct{ version, locator, brief, patched string }{
			"optional user patch":        {"8", "o@patch:o@npm%3A1.0.0#optional!./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"optional and required":      {"8", "o@patch:o@npm%3A1.0.0#optional!./o.patch&./p.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"Yarn 3 builtin":             {"6", "o@patch:o@npm%3A1.0.0#~builtin<compat/typescript>::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"Yarn 3 tilde slash":         {"6", "o@patch:o@npm%3A1.0.0#~/.yarn/patches/o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"Yarn 3 optional! is a path": {"6", "o@patch:o@npm%3A1.0.0#optional!./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"Yarn 2 or 3.0 tilde":        {"4", "o@patch:o@npm%3A1.0.0#~builtin<compat/typescript>::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"Yarn 2 or 3.0 plain path":   {"4", "o@patch:o@npm%3A1.0.0#./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"Yarn 2 tilde is a path":     {"3", "o@patch:o@npm%3A1.0.0#~builtin<compat/typescript>::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"Yarn 4 tilde is a path":     {"8", "o@patch:o@npm%3A1.0.0#~builtin<compat/typescript>::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"project path":               {"8", "o@patch:o@npm%3A1.0.0#~/.yarn/patches/o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			"no patch path":              {"8", "o@patch:o@npm%3A1.0.0#::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"undecodable patch path":     {"8", "o@patch:o@npm%3A1.0.0#./o%zz.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"nested in a required patch": {"8", strings.Replace(nested, "https%253A%252F%252Fgithub.com%252Fo%252Fn.git%2523commit=abc", "npm%253A1.0.0", 1), "n@1.0.0 -/- remote - -", "1"},
			// GitFetcher fetches only a reference isGitUrl accepts, which the table does not model.
			"nested git source": {"8", nested, "n@1.0.0 -/- git github.com -", ""},
			// Yarn fails the install on a required patch at any depth, so an optional outer patch
			// of a required inner one is patched.
			"undecodable list at a depth": {"6", "lodash@patch:lodash@patch%3Alodash%40npm%253A4.17.21%23patches%252Finner.patch#patches%2F%ZZ.patch::locator=w%40workspace%3A.&version=4.17.21",
				"lodash@1.0.0 -/- remote - -", ""},
			"undecodable inner locator": {"6", "lodash@patch:lodash@npm%ZZ4.17.21#patches/foo.patch::locator=w%40workspace%3A.&version=4.17.21",
				"lodash@1.0.0 -/- - - -", ""},
			"patch list not UTF-8":    {"8", "o@patch:o@npm%3A1.0.0#%FF::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"inner locator not UTF-8": {"8", "o@patch:o@npm%3A1.0.0%FF#./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- - - -", ""},
			// parseRange decodes the whole source and needs a `#` with no `::` before it.
			"name escape not decodable": {"8", "foo@patch:foo%zz@npm%3A1.0.0#./a.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "foo@1.0.0 -/- - - -", ""},
			"encoded @":                 {"8", "foo@patch:foo%40npm%3A1.0.0#./a.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "foo@1.0.0 -/- remote - -", "1"},
			":: before #":               {"8", "foo@patch:foo@npm%3A1.0.0::locator=w%40workspace%3A.&version=1.0.0#./a.patch", "foo@1.0.0 -/- - - -", ""},
			"no #":                      {"8", "foo@patch:foo@npm%3A1.0.0::locator=w%40workspace%3A.&version=1.0.0", "foo@1.0.0 -/- - - -", ""},
			"required under an optional": {"8", "a@patch:a@patch%3Aa@npm%253A1.0.0%23./inner.patch%3A%3Alocator%3Dw%2540workspace%253A.%26version=1.0.0&hash=1#optional!./o.patch::locator=w%40workspace%3A.&version=1.0.0&hash=2",
				"a@1.0.0 -/- remote - -", "1"},
			// Past yarnPatchDepth the inner layers are not read, and one may not decode.
			"nested too deep": {"8", deep, "d@1.0.0 -/- - - -", ""},
			// parseSpec hands a single `locator` binding to parseLocator, which throws for `/`, an
			// empty value or the reference `unknown`, and a repeated one is an array it passes over,
			// which leaves a relative patch with no parent, so onRelative throws.
			// parseSpec parses the decoded source with parseLocator, which refuses a name with a
			// `/` and no scope, and the reference `unknown`.
			"source reference unknown": {"8", "o@patch:o@unknown#./o.patch::locator=w%40workspace%3A.&version=1.0.0", "o@1.0.0 -/- - - -", ""},
			"source name with a slash": {"8", "o@patch:a%2Fb@npm%3A1.0.0#./o.patch::locator=w%40workspace%3A.&version=1.0.0", "o@1.0.0 -/- - - -", ""},
			// RANGE_REGEX reads the selector and bindings with `.`, which stops at a line terminator.
			// PatchFetcher skips a patch whose source is null, as a builtin no hook supplies is
			// (loadPatchFiles and PatchFetcher.ts at 4.9.2), so a builtin alone proves nothing.
			"a builtin alone":       {"8", "o@patch:o@npm%3A1.0.0#builtin<compat/lodash>::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", ""},
			"a builtin and a patch": {"8", "o@patch:o@npm%3A1.0.0#builtin<compat/lodash>&./p.patch::locator=w%40workspace%3A.&version=1.0.0&hash=1", "o@1.0.0 -/- remote - -", "1"},
			// makeIdent refuses a scope that starts with `@`, and js-yaml decodes `\x0a` to a line
			// terminator RANGE_REGEX refuses.
			"source scope with two @":     {"8", "o@patch:%40%40scope%2Fo@npm%3A1.0.0#./o.patch::locator=w%40workspace%3A.&version=1.0.0", "o@1.0.0 -/- - - -", ""},
			"parent scope with two @":     {"8", "o@patch:o@npm%3A1.0.0#./o.patch::locator=%40%40scope%2Fapp%40workspace%3A.", "o@1.0.0 -/- - - -", ""},
			"scoped source":               {"8", "o@patch:%40s%2Fo@npm%3A1.0.0#./o.patch::locator=w%40workspace%3A.&version=1.0.0", "o@1.0.0 -/- remote - -", "1"},
			"parent locator refused":      {"8", "o@patch:o@npm%3A1.0.0#./o.patch::version=1.0.0&locator=%2F", "o@1.0.0 -/- - - -", ""},
			"parent locator empty":        {"8", "o@patch:o@npm%3A1.0.0#./o.patch::version=1.0.0&locator=", "o@1.0.0 -/- - - -", ""},
			"parent locator unknown":      {"8", "o@patch:o@npm%3A1.0.0#./o.patch::locator=app%40unknown", "o@1.0.0 -/- - - -", ""},
			"parent locator no reference": {"8", "o@patch:o@npm%3A1.0.0#./o.patch::locator=app", "o@1.0.0 -/- - - -", ""},
			"parent locator plus":         {"8", "o@patch:o@npm%3A1.0.0#./o.patch::locator=a+b%40workspace%3A.", "o@1.0.0 -/- remote - -", "1"},
			"parent locator array":        {"8", "o@patch:o@npm%3A1.0.0#./o.patch::locator=%2F&locator=%2F", "o@1.0.0 -/- remote - -", ""},
			// querystring makes a repeated binding an array, which parseSpec passes over, whatever
			// either value is, and a `~/` path needs no parent.
			"parent locator array, undecodable": {"8", "o@patch:o@npm%3A1.0.0#~/p.patch::locator=bad%&locator=other", "o@1.0.0 -/- remote - -", "1"},
			"parent locator inner": {"8", "a@patch:a@patch%3Aa@npm%253A1.0.0%23./inner.patch%3A%3Alocator%3D%252F#./o.patch::version=1.0.0",
				"a@1.0.0 -/- - - -", ""},
		} {
			data := "__metadata:\n  version: " + test.version + "\n\n\"" + test.locator + "\":\n  version: 1.0.0\n  resolution: \"" +
				test.locator + "\"\n"
			result := parseYarn([]byte(data))
			clean(t, result)
			t.Run(name, func(t *testing.T) { check(t, result, []want{{test.brief, test.patched}}) })
		}
		// A line terminator in a header or a resolution, decoded from an escape or not, is one
		// parseDescriptor's and parseLocator's `.` does not match, so Yarn throws and the file is
		// not modeled.
		for _, locator := range []string{"o@patch:o@npm%3A1.0.0#./o.patch\\n",
			"o@patch:o@npm%3A1.0.0#./o.patch::hash=1\\n", "o@patch:o@npm%3A1.0.0#./o.patch\\x0a",
			"o@patch:o@npm%3A1.0.0#./o.patch\\L"} {
			data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
				locator + "\"\n"
			if result := parseYarn([]byte(data)); !unmodeled(result) || result.ErrorLine != 4 {
				t.Errorf("%s: %+v, want unmodeled at line 4", locator, result)
			}
		}
	})
	t.Run("pnpm 9.0", func(t *testing.T) {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(patch_hash=abc)(b@1.0.0): {}\n\n  a@1.0.0(patch_hash=abc): {}\n\n" +
			"  b@1.0.0(c@1.0.0(patch_hash=def)): {}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		// pnpm 9 and 10 can install on past a patch that fails, so a 9.0 hash is unknown.
		check(t, result, []want{{"a@1.0.0 -/- remote - ++", ""}, {"b@1.0.0 -/- remote - ++", "0"}})
	})
	t.Run("pnpm 9.0 without a snapshot of its own", func(t *testing.T) {
		// a's hash is written only in a peer group, b's group nests c's hash, which is not b's,
		// and nothing writes d's.
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"  d@1.0.0:\n    resolution: {integrity: " + integrityC + "}\n\n" +
			"snapshots:\n\n  e@file:e(a@1.0.0(patch_hash=abc)(b@1.0.0(c@1.0.0(patch_hash=def)))): {}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/- remote - ++", ""}, {"b@1.0.0 -/- remote - ++", ""},
			{"d@1.0.0 -/- remote - ++", ""}})
	})
	t.Run("pnpm 9.0 hashes that disagree", func(t *testing.T) {
		// Peer groups name two hashes for a, f's own snapshots two hashes, and g's one hash and
		// none, so none of them is reported patched under either hash. h's agree.
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  f@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"  g@1.0.0:\n    resolution: {integrity: " + integrityC + "}\n\n" +
			"  h@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  e@file:e(a@1.0.0(patch_hash=abc)): {}\n\n  e@file:f(a@1.0.0(patch_hash=def)): {}\n\n" +
			"  f@1.0.0(patch_hash=abc)(x@1.0.0): {}\n\n  f@1.0.0(patch_hash=def)(y@1.0.0): {}\n\n" +
			"  g@1.0.0(patch_hash=abc)(x@1.0.0): {}\n\n  g@1.0.0(y@1.0.0): {}\n\n" +
			"  h@1.0.0(patch_hash=abc)(x@1.0.0): {}\n\n  h@1.0.0(patch_hash=abc)(y@1.0.0): {}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/- remote - ++", ""}, {"f@1.0.0 -/- remote - ++", ""},
			{"g@1.0.0 -/- remote - ++", ""}, {"h@1.0.0 -/- remote - ++", ""}})
	})
	t.Run("pnpm 6.0", func(t *testing.T) {
		data := "lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /a@1.0.0(patch_hash=abc):\n    resolution: {integrity: " + integrityA + "}\n    patched: true\n\n" +
			"  /b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/prod remote - ++", "1"}, {"b@1.0.0 -/prod remote - ++", "0"}})
	})
	// pnpm 7 and 8 skip an optional dependency whose build, the patch included, fails
	// (buildDependency in build-modules at v7.33.7 and v8.15.9), so its patch is unknown.
	t.Run("pnpm 6.0 and 5.4 optional", func(t *testing.T) {
		for _, data := range []string{"lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /a@1.0.0(patch_hash=abc):\n    resolution: {integrity: " + integrityA + "}\n    optional: true\n    patched: true\n",
			"lockfileVersion: 5.4\n\npackages:\n\n" +
				"  /a/1.0.0_abc:\n    resolution: {integrity: " + integrityA + "}\n    optional: true\n    patched: true\n"} {
			result := parsePnpm([]byte(data))
			clean(t, result)
			if got := patchedColumn(result); !reflect.DeepEqual(got, []string{""}) {
				t.Errorf("patched = %q, want NULL", got)
			}
		}
	})
	t.Run("pnpm 5.4", func(t *testing.T) {
		data := "lockfileVersion: 5.4\n\npackages:\n\n" +
			"  /a/1.0.0_abc:\n    resolution: {integrity: " + integrityA + "}\n    patched: true\n\n" +
			"  /b/1.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 -/prod remote - ++", "1"}, {"b@1.0.0 -/prod remote - ++", "0"}})
		repeated := strings.Replace(data, "    patched: true\n", "    patched: true\n    patched: true\n", 1)
		if result := parsePnpm([]byte(repeated)); !result.Malformed {
			t.Errorf("a repeated patched field: %+v, want malformed", result)
		}
	})
	t.Run("pnpm 9.0 snapshots past the cap", func(t *testing.T) {
		var snapshots strings.Builder
		snapshots.WriteString("  b@1.0.0: {}\n")
		for index := range maxRecordsPerFile {
			snapshots.WriteString("  f" + strconv.Itoa(index) + "@1.0.0: {}\n")
		}
		snapshots.WriteString("  a@1.0.0(patch_hash=abc): {}\n")
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\nsnapshots:\n\n" +
			snapshots.String()
		result := parsePnpm([]byte(data))
		if !result.Truncated {
			t.Errorf("truncated = false, want the snapshot cap reported")
		}
		check(t, result, []want{{"a@1.0.0 -/- remote - ++", ""}, {"b@1.0.0 -/- remote - ++", "0"}})
		// The hash of each snapshot past the cap of a key with one kept is still read, so a
		// patched one there leaves b's patch unknown rather than 0.
		late := strings.Replace(data, "  a@1.0.0(patch_hash=abc): {}\n",
			"  a@1.0.0(patch_hash=abc): {}\n  b@1.0.0(patch_hash=def): {}\n", 1)
		check(t, parsePnpm([]byte(late)), []want{{"a@1.0.0 -/- remote - ++", ""}, {"b@1.0.0 -/- remote - ++", ""}})
	})
	t.Run("Bun", func(t *testing.T) {
		// lock writes patchedDependencies where Bun's writer does, after workspaces.
		lock := func(patches string) string {
			return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1.0.0", "b": "1.0.0"}}},
			  "patchedDependencies": ` + patches + `,
			  "packages": {"a": ["a@1.0.0", "", {}, "` + integrityA + `"], "b": ["b@1.0.0", "", {}, "` +
				integrityB + `"]}}`
		}
		result := parseBun([]byte(lock(`{"a@1.0.0": "patches/a.patch"}`)))
		clean(t, result)
		check(t, result, []want{{"a@1.0.0 direct_root/prod remote - ++", "1"},
			{"b@1.0.0 direct_root/prod remote - ++", "0"}})
		// Bun's writer writes patchedDependencies only as an object of paths with a member, each key
		// once and with no escape but those it writes, so any other form is not modeled.
		for _, patches := range []string{`null`, `[]`, `{}`, `{"a@1.0.0": 1}`, `{"a@1.0.0": null}`,
			`{"a@1.0.0": "\u002e"}`, `{"a\u00401.0.0": "patches/a.patch"}`,
			`{"a@1.0.0": "patches/a.patch", "a@1.0.0": "."}`, `{"a@1.0.0": ".", "a@1.0.0": "patches/a.patch"}`} {
			if result := parseBun([]byte(lock(patches))); !unmodeled(result) || result.ErrorLine != 2 {
				t.Errorf("patchedDependencies %s: %+v, want not modeled at line 2", patches, result)
			}
		}
		// Bun fails the install for a patch path that names a directory, so only a plain file
		// path, relative or absolute, is patched. Bun reads an absolute one as written.
		for _, patchPath := range []string{`"/home/a.patch"`, `"/opt/./a.patch"`} {
			result := parseBun([]byte(lock(`{"a@1.0.0": ` + patchPath + `}`)))
			clean(t, result)
			check(t, result, []want{{"a@1.0.0 direct_root/prod remote - ++", "1"},
				{"b@1.0.0 direct_root/prod remote - ++", "0"}})
		}
		for _, patchPath := range []string{`""`, `"."`, `".."`, `"patches/"`, `"patches/.."`, `"/"`,
			`"/.."`, `"/home/"`, `"patches\\a.patch"`, `"C:/a.patch"`,
			// On Windows Bun reads a path starting with `//` as a UNC volume, and `//server/share`
			// as the share's root directory.
			`"//server/share"`, `"//opt/a.patch"`, `"///a.patch"`} {
			result := parseBun([]byte(lock(`{"a@1.0.0": ` + patchPath + `}`)))
			clean(t, result)
			check(t, result, []want{{"a@1.0.0 direct_root/prod remote - ++", ""},
				{"b@1.0.0 direct_root/prod remote - ++", "0"}})
		}
		// Bun reads the first of a repeated lockfileVersion, so a first one it does not read makes
		// the file unsupported, and its writer writes each key once, so any other repeat is not
		// modeled.
		if result := parseBun([]byte(`{"lockfileVersion": 99, "lockfileVersion": 1, "workspaces": {"": {}}}`)); !result.Unsupported {
			t.Errorf("a repeated lockfileVersion, first 99: %+v, want unsupported", result)
		}
		for name, data := range map[string]string{
			"lockfileVersion": `{"lockfileVersion": 1, "lockfileVersion": 99, "workspaces": {"": {}}, "packages": {}}`,
			"workspaces":      `{"lockfileVersion": 1, "workspaces": [], "workspaces": {"": {}}, "packages": {}}`,
			"packages":        `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}, "packages": {}}`,
			"patchedDependencies": `{"lockfileVersion": 1, "workspaces": {"": {}}, "patchedDependencies": {"a@1.0.0": "a.patch"},
			  "patchedDependencies": {"a@1.0.0": "a.patch"}, "packages": {}}`,
		} {
			if result := parseBun([]byte(data)); !unmodeled(result) {
				t.Errorf("a repeated %s: %+v, want not modeled", name, result)
			}
		}
	})
}

// TestNodeSemverNumbers: npm, pnpm, Yarn and Corepack read versions with node-semver, which
// refuses a number past JavaScript's largest safe integer, so such a version is dropped and
// counted, while Bun reads 64-bit numbers and lists it.
func TestNodeSemverNumbers(t *testing.T) {
	npm := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "9007199254740992.0.0"},
	  "node_modules/b": {"version": "9007199254740991.0.0"}}}`))
	if got := briefs(npm); len(got) != 1 || !strings.HasPrefix(got[0], "b@9007199254740991.0.0") || npm.Dropped != 1 {
		t.Errorf("npm: %q, dropped %d, want b listed and a dropped", got, npm.Dropped)
	}
	bun := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"a": ["a@9007199254740992.0.0", "", {}, "` +
		integrityA + `"]}}`))
	if got := briefs(bun); len(got) != 1 || !strings.HasPrefix(got[0], "a@9007199254740992.0.0") {
		t.Errorf("bun: %q, want a listed", got)
	}
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, corepackFolders()[0], "yarn", "9007199254740992.0.0", corepackMarkerFile), `{}`)
	rows := corepackRows(projectscan.HomeScope{Home: home, Wanted: func(string) bool { return true },
		Continue: func() bool { return true }})
	if len(rows) != 1 || rows[0].Entry.Listed() || rows[0].Warning.Code != warnEntriesDropped {
		t.Errorf("Corepack: %+v, want one entries_dropped row", rows)
	}
}

// TestPnpmPatchEvidence: a patch hash in a peer group counts only where pnpm writes one, right
// after the package's name and version, and a key with one elsewhere is unknown, read in time
// linear in the key. Past the snapshot cap, a package with no snapshot kept is unknown, and one
// whose kept snapshots name no hash is unknown when a snapshot past the cap names one.
func TestPnpmPatchEvidence(t *testing.T) {
	t.Run("a hash after a peer group", func(t *testing.T) {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  c@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"snapshots:\n\n  e@file:e(a@1.0.0(c@1.0.0(patch_hash=x))(patch_hash=y)): {}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{"", ""}) {
			t.Errorf("patched = %q, want both NULL", got)
		}
	})
	t.Run("an empty hash", func(t *testing.T) {
		// pnpm never writes an empty hash, so it says nothing either way.
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  c@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"snapshots:\n\n  b@file:b(a@1.0.0(patch_hash=)): {}\n\n  c@1.0.0(patch_hash=): {}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{"", ""}) {
			t.Errorf("patched = %q, want both NULL", got)
		}
	})
	// Nested groups, a hash after a group or a group inside a hash, are read in memory linear in
	// the key, measured by allocation rather than time, and make a NULL.
	for name, key := range map[string]string{
		"a long nested key": "e@1.0.0" + strings.Repeat("(a@1.0.0", 20000) + "(patch_hash=x)" +
			strings.Repeat(")(patch_hash=y)", 19999) + ")",
		"groups inside a hash": "e@1.0.0(a@1.0.0" + strings.Repeat("(patch_hash=x", 4000) +
			strings.Repeat(")", 4001),
	} {
		t.Run(name, func(t *testing.T) {
			data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
				"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
				"snapshots:\n\n  '" + key + "': {}\n"
			result, allocated := allocatedBy(parsePnpm, []byte(data))
			if !raceEnabled && allocated > 64*uint64(len(data)) {
				t.Errorf("a %d-byte file allocated %d bytes", len(data), allocated)
			}
			if got := patchedColumn(result); !reflect.DeepEqual(got, []string{""}) {
				t.Errorf("patched = %q, want NULL", got)
			}
		})
	}
	t.Run("a hash whose group does not close", func(t *testing.T) {
		// The hash group closes and foo's does not, so the key does not say foo's hash.
		got := pnpmPeerPatches(map[string][]string{"bar@1.0.0": {"bar@1.0.0(foo@1.0.0(patch_hash=abc)"},
			"baz@1.0.0": {"baz@1.0.0(qux@1.0.0(patch_hash=abc))"}})
		if got["foo@1.0.0"] != pnpmPatchConflict || got["qux@1.0.0"] != pnpmPatchIdentity("abc") {
			t.Errorf("patches = %q, want foo's unknown and qux's abc", got)
		}
	})
	t.Run("peer groups nested past the depth cap", func(t *testing.T) {
		// One key that opens a group on every other byte keeps no more than maxPeerGroupDepth
		// open, and a's hash, which only that key would give, is withheld.
		depth := 1 << 20
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n\n  b@1.0.0:\n    resolution: {integrity: " + integrityA +
			"}\n\nsnapshots:\n\n  'b@1.0.0(a@1.0.0(patch_hash=abc)" + strings.Repeat("(", depth) +
			strings.Repeat(")", depth) + ")': {}\n"
		result, allocated := allocatedBy(parsePnpm, []byte(data))
		if !raceEnabled && allocated > 16*uint64(len(data)) {
			t.Errorf("a %d-byte file allocated %d bytes", len(data), allocated)
		}
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{"", "0"}) {
			t.Errorf("patched = %q, want a NULL and b 0", got)
		}
		shallow := pnpmPeerPatches(map[string][]string{"b@1.0.0": {"b@1.0.0(a@1.0.0(patch_hash=abc)" +
			strings.Repeat("(", 126) + strings.Repeat(")", 126) + ")"}})
		if shallow["a@1.0.0"] != pnpmPatchIdentity("abc") {
			t.Errorf("128 groups open: patches = %q, want a's abc", shallow)
		}
	})
	t.Run("an own snapshot with a group in its hash", func(t *testing.T) {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(patch_hash=x(patch_hash=y)): {}\n"
		if got := patchedColumn(parsePnpm([]byte(data))); !reflect.DeepEqual(got, []string{""}) {
			t.Errorf("patched = %q, want NULL", got)
		}
	})
	t.Run("an empty hash in a later snapshot", func(t *testing.T) {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(x@1.0.0): {}\n\n  a@1.0.0(patch_hash=)(y@1.0.0): {}\n"
		if got := patchedColumn(parsePnpm([]byte(data))); !reflect.DeepEqual(got, []string{""}) {
			t.Errorf("patched = %q, want NULL", got)
		}
	})
	// pnpm writes a package's own hash before its peer groups, so one after a group is unknown,
	// and one inside a peer group is the peer's.
	for name, test := range map[string]struct{ data, want string }{
		"a 9.0 snapshot with a hash after a group": {data: "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(c@1.0.0)(patch_hash=abc): {}\n"},
		"a 6.0 key with a hash after a group": {data: "lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /a@1.0.0(c@1.0.0)(patch_hash=abc):\n    resolution: {integrity: " + integrityA + "}\n"},
		"a 6.0 key with two hashes": {data: "lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /a@1.0.0(patch_hash=abc)(patch_hash=def):\n    resolution: {integrity: " + integrityA + "}\n"},
		"a 9.0 snapshot with a hash in a peer group": {data: "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(c@1.0.0(patch_hash=abc)): {}\n", want: patchedNo},
	} {
		t.Run(name, func(t *testing.T) {
			if got := patchedColumn(parsePnpm([]byte(test.data))); !reflect.DeepEqual(got, []string{test.want}) {
				t.Errorf("patched = %q, want %q", got, test.want)
			}
		})
	}
	t.Run("past the snapshot cap", func(t *testing.T) {
		var data strings.Builder
		data.WriteString("lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"  d@1.0.0:\n    resolution: {integrity: " + integrityC + "}\n\n" +
			"  g@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"snapshots:\n\n  a@1.0.0(x@1.0.0): {}\n\n  d@1.0.0(patch_hash=abc)(x@1.0.0): {}\n\n" +
			"  e@1.0.0(b@1.0.0(patch_hash=def)): {}\n\n  g@1.0.0(patch_hash=abc)(x@1.0.0): {}\n\n")
		for index := 4; index < maxRecordsPerFile; index++ {
			fmt.Fprintf(&data, "  f%d@1.0.0: {}\n\n", index)
		}
		data.WriteString("  a@1.0.0(patch_hash=abc)(y@1.0.0): {}\n\n  d@1.0.0(patch_hash=abc)(y@1.0.0): {}\n\n" +
			"  g@1.0.0(patch_hash=def)(y@1.0.0): {}\n")
		result := parsePnpm([]byte(data.String()))
		if !result.PnpmSnapshotsPartial {
			t.Fatalf("the snapshots were not cut at the cap")
		}
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{"", "", "", ""}) {
			t.Errorf("patched = %q, want all NULL", got)
		}
	})
}

// TestPnpmPatchHashCostsMemoryOnce: a patch hash keys a row by a fixed-size digest found once per
// `packages:` key, so a long hash that many entries share, from their own snapshot or a peer
// group, costs memory in proportion to the file rather than a copy in each entry and its key.
func TestPnpmPatchHashCostsMemoryOnce(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	hash := strings.Repeat("a", 1<<20)
	for name, snapshot := range map[string]string{"own snapshot": "foo@1.0.0(patch_hash=" + hash + ")",
		"peer group": "bar@1.0.0(foo@1.0.0(patch_hash=" + hash + "))"} {
		var packages strings.Builder
		for index := range 64 {
			packages.WriteString("  foo@1.0.0(peer" + strconv.Itoa(index) + "@1.0.0):\n    resolution: {integrity: " +
				integrityA + "}\n")
		}
		data := []byte("lockfileVersion: '9.0'\n\npackages:\n\n" + packages.String() + "\nsnapshots:\n\n  " +
			snapshot + ": {}\n")
		result, allocated := allocatedBy(parsePnpm, data)
		if len(result.Entries) != 1 || result.Entries[0].Patched != "" || allocated > 16<<20 {
			t.Errorf("%s: %+v, allocated %d bytes, want one patched row and at most 16 MiB", name,
				result.Entries, allocated)
		}
	}
}

// TestYarnLockTabs: a tab Yarn's readers do not read the same way makes a yarn.lock undecided, so
// nothing is listed from it, a tab both read the same way is read as they read it, and a tab-led
// field line stays malformed. Berry is read by js-yaml, where 4.x refuses a tab in a content line's
// indentation and 3.x, which Yarn 2 to 4.0 bundle, reads the line as indented by the spaces before
// the tab. Yarn 1's writer writes no tab, so a Classic one outside a comment at column 0 is
// unmodeled.
func TestYarnLockTabs(t *testing.T) {
	berry := func(entry string) string {
		return "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + entry
	}
	classic := func(entry string) string {
		return "# yarn lockfile v1\n\na@^1.0.0:\n" + entry
	}
	berryFields := "  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	classicFields := "  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n"
	for name, test := range map[string]struct {
		data        string
		undecided   int
		unmodeled   int
		malformed   bool
		noMarker    bool
		unsupported bool
		want        []string
	}{
		"berry, tab-led dependencies line": {data: berry(berryFields + "\tdependencies:\n    b: npm:^2.0.0\n"),
			undecided: 7},
		"berry, tab after the indentation": {data: berry("  \tversion: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"),
			undecided: 5},
		"berry, tab-led header": {data: "__metadata:\n  version: 8\n\n\t\"a@npm:^1.0.0\":\n" + berryFields,
			undecided: 4},
		// An unmodeled form after the tab stops the scan, and the earlier tab decides the warning.
		"berry, tab-led dependencies line, then a flow dependencies map": {data: berry(berryFields+
			"\tdependencies:\n    b: npm:^2.0.0\n") + "\n\"c@npm:^1.0.0\":\n  version: 1.0.0\n" +
			"  resolution: \"c@npm:1.0.0\"\n  dependencies: {b: \"npm:1.0.0\"}\n", undecided: 7},
		"berry, flow dependencies map, then a tab-led line": {data: berry(berryFields +
			"  dependencies: {b: \"npm:1.0.0\"}\n\tchecksum: x\n"), unmodeled: 7},
		// Forms held with their mappings are judged by a read version's layout, so an unsupported
		// version decides the warning over them and over the tab.
		"berry, unsupported version, tab, then a flow dependencies map": {data: "__metadata:\n  version: 99\n\n" +
			"\"a@npm:^1.0.0\":\n" + berryFields + "\tdependencies:\n    b: npm:^2.0.0\n  dependencies: {}\n" +
			"\"c@npm:^1.0.0\":\n  dependencies: {b: \"npm:1.0.0\"}\n", unsupported: true},
		"berry, tab-led field line": {data: berry("\tversion: 1.0.0\n"), unmodeled: 5},
		// js-yaml 3 reads a tab-led header with a value at indentation 0, which a later repeat of
		// the header replaces, and js-yaml 4 refuses the tab.
		"berry, tab-led header with a scalar value": {
			data: "__metadata:\n  version: 8\n\n\t\"a@npm:^1.0.0\": x\n\"a@npm:^1.0.0\":\n" + berryFields, undecided: 4},
		"berry, tab-led header with a flow value": {
			data:      "__metadata:\n  version: 8\n\n\t\"a@npm:^1.0.0\": {version: 1.0.0}\n\"a@npm:^1.0.0\":\n" + berryFields,
			undecided: 4},
		"berry, tab-led scoped header with a scalar value": {
			data: "__metadata:\n  version: 8\n\n\t\"@scope/a@npm:^1.0.0\": x\n\"@scope/a@npm:^1.0.0\":\n" + berryFields, undecided: 4},
		"berry, tab-led __metadata with a scalar value": {
			data:      "__metadata:\n  version: 8\n\n\t__metadata: x\n__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + berryFields,
			undecided: 4},
		"berry, version:<tab>": {data: berry("  version:\t1.0.0\n  resolution: \"a@npm:1.0.0\"\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, tab after the header's colon": {
			data: "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\t\n" + berryFields,
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, tab after a dependency's colon": {data: berry(berryFields) +
			"\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
			"  dependencies:\n    a:\tnpm:^1.0.0\n",
			want: []string{"a@1.0.0 direct_root/- remote - -"}},
		"berry, tab inside a quoted string": {data: berry(berryFields + "  checksum: \"10c0/ab\tcd\"\n"),
			want: []string{"a@1.0.0 -/- remote - +"}},
		"berry, tab-only line and tab before a comment": {data: berry(berryFields + "\t\n\t# note\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, tab before a ? header": {data: "__metadata:\n  version: 8\n\n\t? \"a@npm:^1.0.0\"\n:\n" + berryFields,
			undecided: 4},
		// A tab in an explicit key's `?` or `:` line leaves the file undecided, at the key's line.
		"berry, tab before a ? header's :": {data: "__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n\t:\n" + berryFields,
			undecided: 4},
		// A tab after the `:` is separation to js-yaml 3 and 4.
		"berry, tab after a ? header's :": {data: "__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n:\t\n" + berryFields,
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, first dependency after three, version 99": {data: "__metadata:\n  version: 99\n\n\"a@npm:^1.0.0\":\n" +
			berryFields + "  dependencies:\n   \tb: npm:^2.0.0\n", unsupported: true},
		"berry, tab before __metadata": {data: "\"a@npm:^1.0.0\":\n" + berryFields + "\n\t__metadata:\n  version: 8\n",
			undecided: 5},
		"berry, tab and space before a ? header's :": {data: "__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n\t :\n" + berryFields,
			undecided: 4},
		"berry, a quoted key with a colon": {data: berry(berryFields + "  \"version:\": 9.9.9\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, __metadata<tab>:": {data: "__metadata\t:\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + berryFields,
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, __metadata<space>:<tab>": {data: "__metadata :\t\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + berryFields,
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, field with no colon, tab":   {data: berry("  version\t1.0.0\n  resolution: \"a@npm:1.0.0\"\n"), unmodeled: 6},
		"berry, field with no colon, space": {data: berry("  version 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"), unmodeled: 6},
		"berry, __metadata:<tab>": {data: "__metadata:\t\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + berryFields,
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, ?<tab> explicit key and :<tab>": {
			data:      "__metadata:\n  version: 8\n\n?\t\"a@npm:^1.0.0\"\n:\t\n" + berryFields,
			undecided: 4},
		"berry, tab before a field's colon": {
			data: berry("  version\t: 1.0.0\n  resolution \t: \"a@npm:1.0.0\"\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"berry, tab before a dependency's and the version's colon": {
			data: "__metadata:\n  version\t: 8\n\n" + "\"a@npm:^1.0.0\":\n" + berryFields +
				"\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
				"  dependencies:\n    a\t: npm:^1.0.0\n",
			want: []string{"a@1.0.0 direct_root/- remote - -"}},
		// js-yaml 3 refuses a continuation line at 1 or 3 spaces. A mapping's first line takes its
		// column, the tab counted as one, so js-yaml 3 reads ` <tab>version` after a header as a
		// mapping at 2 and `   <tab>b` after `dependencies:` as one at 4, which js-yaml 4 refuses.
		"berry, tab after one space":         {data: berry("  version: 1.0.0\n \tresolution: \"a@npm:1.0.0\"\n"), unmodeled: 6},
		"berry, tab after three spaces":      {data: berry(berryFields + "  dependencies:\n    a: npm:^1.0.0\n   \tb: npm:^2.0.0\n"), unmodeled: 9},
		"berry, first field after one space": {data: berry(" \tversion: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"), undecided: 5},
		"berry, first dependency after three": {data: berry(berryFields + "  dependencies:\n   \tb: npm:^2.0.0\n"),
			undecided: 8},
		"berry, after an earlier tab":   {data: berry(" \tversion: 1.0.0\n \tresolution: \"a@npm:1.0.0\"\n"), undecided: 5},
		"berry, header after one space": {data: "__metadata:\n  version: 8\n\n \t\"a@npm:^1.0.0\":\n" + berryFields, unmodeled: 4},
		"berry, space before a field's colon": {data: berry("  version : 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"no marker, with a tab": {data: "foo:\n  bar\tbaz\n", noMarker: true},
		// js-yaml 3 takes a mapping's level from its first line, so a tab after spaces at that level
		// continues the mapping there, and js-yaml 4 refuses the tab.
		"berry, tab at a one-space mapping's level": {
			data: berry(" version: 1.0.0\n \tresolution: \"a@npm:1.0.0\"\n"), undecided: 6},
		"berry, tab at a three-space dependencies level": {
			data:      berry(berryFields + "  dependencies:\n   b: npm:^2.0.0\n   \tc: npm:^3.0.0\n"),
			undecided: 9},
		"berry, tab between levels after dependencies:": {
			data: berry(berryFields + "  dependencies:\n \tb: npm:^2.0.0\n"), unmodeled: 8},
		"berry, tab and space before __metadata": {
			data: "\"a@npm:^1.0.0\":\n" + berryFields + "\n\t __metadata:\n  version: 8\n", undecided: 5},
		"berry, tab before a : with no key": {
			data: "__metadata:\n  version: 8\n\n\t:\n" + berryFields, undecided: 4},
		"berry, tab and space before a ? header": {
			data: "__metadata:\n  version: 8\n\n\t ? \"a@npm:^1.0.0\"\n:\n" + berryFields, undecided: 4},
		// The scan stops at an explicit key it does not read, before the version is weighed.
		"berry, tab and space before a ? header, unsupported version": {
			data:      "__metadata:\n  version: 99\n\n\t ? \"a@npm:^1.0.0\"\n:\n" + berryFields,
			undecided: 4},
		"berry, version not a number, with a tab": {
			data:      "__metadata:\n  version: nope\n\n\"a@npm:^1.0.0\":\n" + berryFields + "\tdependencies:\n",
			unmodeled: 2},
		"berry, unsupported version, with a tab": {
			data:        "__metadata:\n  version: 99\n\n\"a@npm:^1.0.0\":\n" + berryFields + "\tdependencies:\n",
			unsupported: true},
		"classic, tab after the header's colon": {data: "# yarn lockfile v1\n\na@^1.0.0:\t\n" + classicFields,
			unmodeled: 3},
		"classic, tab-led dependencies line": {data: classic(classicFields + "\tdependencies:\n    b \"^2.0.0\"\n"),
			unmodeled: 6},
		"classic, version<tab>": {data: classic("  version\t\"1.0.0\"\n"), unmodeled: 4},
		"classic, tab inside a quoted string": {data: classic(classicFields + "  integrity \"sha1-\tx\"\n"),
			unmodeled: 6},
		"classic, tab-led field line":         {data: classic("\tversion \"1.0.0\"\n"), unmodeled: 4},
		"classic, tab in an indented comment": {data: classic(classicFields + "  # a\tnote\n"), unmodeled: 6},
		"classic, tab in a comment": {data: classic(classicFields + "\n# a\tnote\n"),
			want: []string{"a@1.0.0 -/- remote registry.yarnpkg.com -"}},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseYarn([]byte(test.data))
			switch {
			case test.malformed:
				if !result.Malformed || result.Undecided || len(result.Entries) != 0 {
					t.Errorf("%+v, want malformed and nothing listed", result)
				}
			case test.noMarker:
				// The Classic reader refuses the file, and with no marker Berry's js-yaml reads it.
				if !unmodeled(result) {
					t.Errorf("%+v, want unmodeled and nothing listed", result)
				}
			case test.unsupported:
				if !result.Unsupported || result.Undecided {
					t.Errorf("%+v, want unsupported", result)
				}
			case test.undecided > 0:
				if !result.Undecided || result.ErrorLine != test.undecided || result.Malformed ||
					len(result.Entries) != 0 {
					t.Errorf("%+v, want undecided at line %d and nothing listed", result, test.undecided)
				}
			case test.unmodeled > 0:
				if !result.FormUnmodeled || result.ErrorLine != test.unmodeled || len(result.Entries) != 0 {
					t.Errorf("%+v, want unmodeled at line %d and nothing listed", result, test.unmodeled)
				}
			default:
				clean(t, result)
				if result.Undecided || result.FormUnmodeled {
					t.Errorf("undecided, want the file read")
				}
				if got := briefs(result); !reflect.DeepEqual(got, test.want) {
					t.Errorf("entries = %q, want %q", got, test.want)
				}
			}
		})
	}
}

// TestNodeSemverSatisfies: the ranges read are those node-semver 7.8.6 desugars to one lower and
// at most one upper bound, and any other is not known.
func TestNodeSemverSatisfies(t *testing.T) {
	type outcome struct{ satisfied, known, invalid bool }
	for test, want := range map[[2]string]outcome{
		{"1.9.9", "^1.2.3"}: {true, true, false}, {"2.0.0", "^1.2.3"}: {false, true, false}, {"1.2.2", "^1.2.3"}: {false, true, false},
		{"0.2.9", "^0.2.3"}: {true, true, false}, {"0.3.0", "^0.2.3"}: {false, true, false},
		{"0.0.3", "^0.0.3"}: {true, true, false}, {"0.0.4", "^0.0.3"}: {false, true, false},
		{"0.0.9", "^0.0"}: {true, true, false}, {"0.1.0", "^0.0"}: {false, true, false}, {"0.9.0", "^0"}: {true, true, false},
		{"1.2.9", "~1.2.3"}: {true, true, false}, {"1.3.0", "~1.2.3"}: {false, true, false}, {"1.9.0", "~1"}: {true, true, false},
		{"1.2.0", "1.2"}: {true, true, false}, {"1.3.0", "1.2"}: {false, true, false}, {"1.9.9", "1"}: {true, true, false},
		{"10.0.0", ">=9.1"}: {true, true, false}, {"9.0.9", ">=9.1"}: {false, true, false},
		{"9.0.0", "*"}: {true, true, false}, {"9.0.0", " ^9.0.0 "}: {true, true, false}, {"9.0.0", ""}: {true, true, false},
		{"9.0.0-rc.1", "^9.0.0"}: {false, true, false}, {"9.0.0-rc.1", "*"}: {false, true, false},
		{"9.0.0", "v9"}: {false, false, false},
		// An x, X or * part and those after it are left out (replaceXRange, replaceCaret and
		// replaceTilde), so `9.x` is `9`, and an x major is `*`.
		{"9.0.0", "9.x"}: {true, true, false}, {"10.0.0", "9.x"}: {false, true, false}, {"9.0.0", "x"}: {true, true, false},
		{"9.5.0", "^9.X"}: {true, true, false}, {"9.1.5", "~9.1.*"}: {true, true, false}, {"9.2.0", "~9.1.*"}: {false, true, false},
		{"9.0.0", ">=9.x"}: {true, true, false}, {"8.9.9", ">=9.x"}: {false, true, false}, {"0.5.0", "^0.x"}: {true, true, false},
		{"1.0.0", "^0.x"}: {false, true, false},
		// replaceXRange leaves a number after an x part as written, which Comparator refuses, while
		// replaceCaret and replaceTilde, which run first, cut the range at the first x part.
		{"9.1.0", "9.x.3"}: {false, true, true}, {"9.1.0", ">=9.x.3"}: {false, true, true},
		{"9.0.0", "x.1"}: {false, true, true}, {"9.0.0", "x.x.1"}: {false, true, true},
		{"9.0.0", ">=x.1"}: {false, true, true},
		// The safe regexes cap a number at 257 digits, so a longer part after an x part of a caret
		// or tilde range fails CARET, TILDE and XRANGE, and Comparator refuses it.
		{"9.1.0", "^9.x.1" + strings.Repeat("0", 257)}: {false, true, true},
		{"9.1.0", "~9.x.1" + strings.Repeat("0", 256)}: {true, true, false}, {"9.1.0", "^9.x.3"}: {true, true, false},
		{"9.0.0", "^x.1"}: {true, true, false}, {"9.0.0", "~x.1"}: {true, true, false}, {"9.1.0", "~9.x.1"}: {true, true, false},
		{"9.0.0", "<9.x"}: {false, false, false}, {"9.1.0", "v9 || ^9007199254740992"}: {false, true, true}, {"9.0.0-rc.1", "x"}: {false, true, false},
		{"9.0.0", "^9007199254740992"}: {false, true, true},
		// node-semver cannot build a bound past MAX_SAFE_INTEGER, so the range is invalid.
		{"9.9007199254740991.0", "~9.9007199254740991"}: {false, true, true},
		{"9007199254740991.0.0", "^9007199254740991"}:   {false, true, true},
		{"0.9007199254740991.0", "^0.9007199254740991"}: {false, true, true}, {"9.1.5", "~9.1"}: {true, true, false},
		// A union is satisfied by any alternative, an empty one matches as `*` does, and one
		// alternative not read leaves the union unknown.
		{"9.1.0", "^8 || ^9"}: {true, true, false}, {"9.1.0", "^8||^9"}: {true, true, false}, {"10.0.0", "^8 || ^9"}: {false, true, false},
		{"10.0.0", "^8 ||"}: {true, true, false}, {"10.0.0", "^8 || *"}: {true, true, false},
		{"9.1.0", "^8 || 9.x"}: {true, true, false}, {"9.1.0", "^9 || ^9007199254740992"}: {false, true, true},
		// node-semver refuses a bound past MAX_SAFE_INTEGER whether or not the version is below the
		// range, so such an alternative leaves the union unknown.
		{"9.1.0", "^9 || ^9007199254740991"}: {false, true, true}, {"9.1.0", "^9 || ~9.9007199254740991"}: {false, true, true},
		{"9.1.0", "^9 || 9007199254740991"}: {false, true, true}, {"9.1.0-rc.1", "^9007199254740991"}: {false, true, true},
	} {
		if satisfied, known, invalid := nodeSemverSatisfies(test[0], test[1]); (outcome{satisfied, known, invalid}) != want {
			t.Errorf("nodeSemverSatisfies(%q, %q) = %v, %v, %v, want %+v", test[0], test[1], satisfied, known, invalid, want)
		}
	}
}

// TestParseManifestLongPinAllocation: a pin that fills a package.json at the size cap is measured
// in UTF-16 code units without a copy of it, so the parse stays within maxParseAllocation.
func TestParseManifestLongPinAllocation(t *testing.T) {
	for name, prefix := range map[string]string{
		"packageManager": `{"packageManager": "yarn@`,
		"devEngines":     `{"devEngines": {"packageManager": {"name": "yarn", "version": "`,
	} {
		t.Run(name, func(t *testing.T) {
			suffix := `"}`
			if name == "devEngines" {
				suffix = `"}}}`
			}
			filler := strings.Repeat("a", maxLockfileSize-len(prefix)-len(suffix))
			result, allocated := allocatedBy(parseManifest, []byte(prefix+filler+suffix))
			if len(result.Entries) != 0 {
				t.Errorf("entries = %v, want none", result.Entries)
			}
			if !raceEnabled && allocated > maxParseAllocation {
				t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
			}
		})
	}
}

// TestParseYarnBerryIndentationLevels: a Berry line is read at the level of the open mapping it
// is at, and a line between two levels, which js-yaml refuses, makes the file malformed.
func TestParseYarnBerryIndentationLevels(t *testing.T) {
	berry := func(entry string) string {
		return "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n" + entry
	}
	resolution := "  resolution: \"a@npm:1.0.0\"\n"
	workspaceWith := func(dependencies string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n" + dependencies + "  languageName: unknown\n" +
			"\"a@npm:^1\":\n  version: 1.0.0\n" + resolution
	}
	for name, test := range map[string]struct {
		data string
		want []string
	}{
		"one-space fields, two-space dependencies": {data: berry(" version: 1.0.0\n" +
			" resolution: \"a@npm:1.0.0\"\n dependencies:\n  resolution: npm:^2.0.0\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		"a field between two levels": {data: berry("  version: 1.0.0\n resolution: \"a@npm:1.0.0\"\n")},
		// A first line that is one quoted scalar is the scalar too, and js-yaml
		// refuses any text or line after it.
		"dependencies as a quoted scalar": {data: workspaceWith("    \"a\"\n"), want: []string{"a@1.0.0 -/- remote - -"}},
		// A colon in a comment is not a separator.
		"a field line with a colon only in its comment": {data: berry("  version: 1.0.0\n" + resolution + "  bad # a: b\n")},
		"a line after a quoted scalar":                  {data: workspaceWith("    \"a\"\n    more\n")},
		// `?` starts an explicit key only before a space, a tab or the line's end, so `?a` is a
		// plain key, and a plain value ending with a colon after it is refused.
		"a ? key with a colon-ended value": {data: workspaceWith("    a: npm:^1\n  ?a: b:\n")},
		// A flow collection is not a plain value, so its colons are not checked as one, and one
		// that does not close on its line is refused.
		"a field in flow style":            {data: workspaceWith("    a: npm:^1\n  dependenciesMeta: {foo: {optional: true}}\n"), want: []string{"a@1.0.0 direct_root/- remote - -"}},
		"a flow field that does not close": {data: workspaceWith("    a: npm:^1\n  dependenciesMeta: {foo: bar\n")},
		// `?`, `-` and `:` start a plain scalar when no space or tab follows them.
		"dependencies as a scalar starting with ?": {data: workspaceWith("    ?a\n"), want: []string{"a@1.0.0 -/- remote - -"}},
		"dependencies as a scalar starting with -": {data: workspaceWith("    -foo\n"), want: []string{"a@1.0.0 -/- remote - -"}},
		"dependencies as a scalar starting with :": {data: workspaceWith("    :foo\n"), want: []string{"a@1.0.0 -/- remote - -"}},
		"text after a quoted scalar":               {data: workspaceWith("    \"a\" x\n")},
		"a quoted scalar that does not close":      {data: workspaceWith("    \"a\n")},
		// js-yaml 3.14.1 and 4.1.0 refuse an escape outside YAML's set, and a \x, \u or \U escape
		// without its 2, 4 or 8 hexadecimal digits.
		"a quoted scalar with an unknown escape": {data: workspaceWith("    \"\\q\"\n")},
		"a quoted scalar with a bad hex escape":  {data: workspaceWith("    \"\\xGG\"\n")},
		"a quoted scalar with a short \\u":       {data: workspaceWith("    \"\\u12\"\n")},
		"a quoted scalar with YAML escapes": {data: workspaceWith("    \"\\x61\\u0062\\U00000063\\N\\_\\ \\/\\t\"\n"),
			want: []string{"a@1.0.0 -/- remote - -"}},
		// js-yaml reads a colon at a plain value's end, or a colon and a space inside it, as a
		// mapping it refuses on that line.
		"a plain value ending with a colon": {data: berry("  version: 1.0.0\n" + resolution + "  languageName: node:\n")},
		"a nested line under such a value":  {data: berry("  version: 1.0.0\n" + resolution + "  languageName: node:\n    extra: 1\n")},
		"a colon and a space in a value":    {data: berry("  version: 1.0.0\n" + resolution + "  languageName: node: x\n")},
		"a : with no key":                   {data: "__metadata:\n  version: 8\n\n:\n  version: 1.0.0\n" + resolution},
		"a metadata line with no colon":     {data: "__metadata:\n  version: 8\n  bad line\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n" + resolution},
		"a dependency with no colon":        {data: berry("  version: 1.0.0\n" + resolution + "  dependencies:\n    c: \"npm:^3.0.0\"\n    b\t\"npm:^2.0.0\"\n")},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseYarn([]byte(test.data))
			if test.want == nil {
				// Only an escape YAML does not define is refused whatever surrounds it, and every
				// other form the scan does not read is unmodeled.
				escape := strings.Contains(name, "escape") || strings.Contains(name, "short \\u")
				if escape && (!result.Malformed || len(result.Entries) != 0) {
					t.Errorf("%+v, want malformed", result)
				}
				if !escape && !unmodeled(result) {
					t.Errorf("%+v, want unmodeled", result)
				}
				return
			}
			clean(t, result)
			if got := briefs(result); !reflect.DeepEqual(got, test.want) {
				t.Errorf("entries = %q, want %q", got, test.want)
			}
		})
	}
}

// TestParseManifest: package.json's packageManager, or devEngines.packageManager when it is
// absent, null or empty, is one row for the package manager Corepack installs, at the version
// without its hash. A valid hash is recorded and never reported, one this table does not check is
// recorded and counted, and a pin it cannot report exactly is dropped and counted.
func TestParseManifest(t *testing.T) {
	sha512 := strings.Repeat("ab", 64)
	sha224 := strings.Repeat("c", 56)
	type want struct {
		entries               []string
		dropped, droppedValue int
	}
	yarn := func(recorded string) []string {
		return []string{"yarn@4.5.0 direct_root/package_manager remote - " + recorded}
	}
	unchecked := map[string]bool{"devEngines invalid range": true, "range not read": true,
		"exact pre-releases past MAX_SAFE_INTEGER": true}
	for name, test := range map[string]struct {
		data string
		want want
	}{
		"sha512 hash":         {`{"packageManager": "yarn@4.5.0+sha512.` + sha512 + `"}`, want{yarn("+"), 0, 0}},
		"sha224 hash":         {`{"packageManager": "yarn@4.5.0+sha224.` + sha224 + `"}`, want{yarn("+"), 0, 0}},
		"no hash":             {`{"packageManager": "pnpm@9.1.0"}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"prerelease":          {`{"packageManager": "pnpm@10.0.0-rc.1"}`, want{[]string{"pnpm@10.0.0-rc.1 direct_root/package_manager remote - -"}, 0, 0}},
		"uppercase hex":       {`{"packageManager": "yarn@4.5.0+sha512.` + strings.ToUpper(sha512) + `"}`, want{yarn("+"), 0, 1}},
		"short hex":           {`{"packageManager": "yarn@4.5.0+sha512.abcd"}`, want{yarn("+"), 0, 1}},
		"algorithm only":      {`{"packageManager": "yarn@4.5.0+sha512"}`, want{yarn("-"), 0, 1}},
		"unchecked algorithm": {`{"packageManager": "yarn@4.5.0+md5.` + strings.Repeat("a", 32) + `"}`, want{yarn("+"), 0, 1}},
		"part after the hash": {`{"packageManager": "yarn@4.5.0+sha512.` + sha512 + `.x"}`, want{yarn("+"), 0, 1}},
		"leading v":           {`{"packageManager": "yarn@v4.5.0"}`, want{yarn("-"), 0, 0}},
		// node-semver's limits: a major past Number.MAX_SAFE_INTEGER is refused, and the 256 code
		// unit cap counts the version with its build metadata, not the name.
		"unsafe major": {`{"packageManager": "yarn@9007199254740992.0.0"}`, want{nil, 1, 0}},
		"largest safe major": {`{"packageManager": "yarn@9007199254740991.0.0"}`,
			want{[]string{"yarn@9007199254740991.0.0 direct_root/package_manager remote - -"}, 0, 0}},
		"long pre-release": {`{"packageManager": "yarn@1.0.0-` + strings.Repeat("a", 111) + `+sha512.` + sha512 + `"}`,
			want{[]string{"yarn@1.0.0-" + strings.Repeat("a", 111) + " direct_root/package_manager remote - +"}, 0, 0}},
		"spaces around": {`{"packageManager": "yarn@ 4.5.0 "}`, want{yarn("-"), 0, 0}},
		"version and hash of 255": {`{"packageManager": "pnpm@1.0.0-` + strings.Repeat("a", 113) + `+sha512.` + strings.Repeat("a", 128) + `"}`,
			want{[]string{"pnpm@1.0.0-" + strings.Repeat("a", 113) + " direct_root/package_manager remote - +"}, 0, 0}},
		"unsupported name":               {`{"packageManager": "bun@1.1.0"}`, want{nil, 1, 0}},
		"custom URL":                     {`{"packageManager": "yarn@https://example.com/yarn.tgz"}`, want{nil, 1, 0}},
		"no version":                     {`{"packageManager": "yarn"}`, want{nil, 1, 0}},
		"not a string":                   {`{"packageManager": 5}`, want{nil, 1, 0}},
		"credential":                     {`{"packageManager": "yarn@1.0.0-glpat-` + strings.Repeat("x", 24) + `"}`, want{nil, 1, 0}},
		"too long":                       {`{"packageManager": "yarn@4.5.0+sha512.` + sha512 + strings.Repeat(".a", 64) + `"}`, want{nil, 1, 0}},
		"last occurrence":                {`{"packageManager": "yarn@4.5.0", "packageManager": "pnpm@9.1.0"}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"key in another case":            {`{"PackageManager": "yarn@4.5.0"}`, want{nil, 0, 0}},
		"none":                           {`{"name": "app", "version": "1.0.0"}`, want{nil, 0, 0}},
		"devEngines exact":               {`{"devEngines": {"packageManager": {"name": "yarn", "version": "4.5.0"}}}`, want{nil, 1, 0}},
		"devEngines with hash":           {`{"devEngines": {"packageManager": {"name": "yarn", "version": "4.5.0+sha512.` + sha512 + `"}}}`, want{nil, 1, 0}},
		"devEngines range":               {`{"devEngines": {"packageManager": {"name": "yarn", "version": "^4.5.0"}}}`, want{nil, 0, 0}},
		"devEngines invalid range":       {`{"devEngines": {"packageManager": {"name": "yarn", "version": "not-a-range!!!"}}}`, want{nil, 0, 0}},
		"devEngines invalid range, warn": {`{"devEngines": {"packageManager": {"name": "yarn", "version": "not-a-range!!!", "onFail": "warn"}}}`, want{nil, 0, 0}},
		"devEngines no version":          {`{"devEngines": {"packageManager": {"name": "yarn"}}}`, want{nil, 0, 0}},
		"devEngines array":               {`{"devEngines": {"packageManager": [{"name": "yarn", "version": "4.5.0"}]}}`, want{nil, 0, 0}},
		"devEngines leading v":           {`{"devEngines": {"packageManager": {"name": "yarn", "version": "v4.5.0"}}}`, want{nil, 1, 0}},
		"devEngines bun":                 {`{"devEngines": {"packageManager": {"name": "bun", "version": "1.1.0"}}}`, want{nil, 1, 0}},
		"empty packageManager":           {`{"packageManager": "", "devEngines": {"packageManager": {"name": "yarn", "version": "4.5.0"}}}`, want{nil, 1, 0}},
		// Only an absent packageManager is none. Corepack passes a value JavaScript reads as false
		// to parseSpec, which throws, unless a usable devEngines takes over, so each is counted.
		"false packageManager, range":    {`{"packageManager": false, "devEngines": {"packageManager": {"name": "pnpm", "version": "^9"}}}`, want{nil, 1, 0}},
		"zero packageManager, range":     {`{"packageManager": -0.0e5, "devEngines": {"packageManager": {"name": "pnpm", "version": "^9"}}}`, want{nil, 1, 0}},
		"false packageManager, exact":    {`{"packageManager": false, "devEngines": {"packageManager": {"name": "yarn", "version": "4.5.0"}}}`, want{nil, 1, 0}},
		"false packageManager, none":     {`{"packageManager": false}`, want{nil, 1, 0}},
		"zero packageManager, none":      {`{"packageManager": 0}`, want{nil, 1, 0}},
		"null packageManager, none":      {`{"packageManager": null}`, want{nil, 1, 0}},
		"empty packageManager, none":     {`{"packageManager": ""}`, want{nil, 1, 0}},
		"false packageManager, ignored":  {`{"packageManager": false, "devEngines": {"packageManager": {"name": 123, "onFail": "ignore"}}}`, want{nil, 1, 0}},
		"false packageManager, warn":     {`{"packageManager": false, "devEngines": {"packageManager": {"name": "pnpm", "version": "not-a-range", "onFail": "warn"}}}`, want{nil, 1, 0}},
		"true packageManager, range":     {`{"packageManager": true, "devEngines": {"packageManager": {"name": "pnpm", "version": "^9"}}}`, want{nil, 1, 0}},
		"non-zero packageManager, range": {`{"packageManager": 0.5, "devEngines": {"packageManager": {"name": "pnpm", "version": "^9"}}}`, want{nil, 1, 0}},
		// Corepack throws when packageManager does not match devEngines, unless onFail is "ignore"
		// or another value it only warns for, and the same for a devEngines name or version it
		// refuses. A range is not evaluated, so a pin it decides is counted.
		"packageManager first":                     {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "yarn", "version": "4.5.0"}}}`, want{nil, 1, 0}},
		"mismatch, onFail error":                   {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "yarn", "onFail": "error"}}}`, want{nil, 1, 0}},
		"mismatch, onFail warn":                    {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "yarn", "onFail": "warn"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"mismatch, onFail ignore":                  {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "yarn", "onFail": "ignore"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"mismatch, onFail null":                    {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "yarn", "onFail": null}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"matching name":                            {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"matching exact version":                   {`{"packageManager": "pnpm@9.1.0+sha512.` + sha512 + `", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.1.0"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - +"}, 0, 0}},
		"exact pre-releases past MAX_SAFE_INTEGER": {`{"packageManager": "pnpm@9.1.0-9007199254740993", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.1.0-9007199254740992"}}}`, want{[]string{"pnpm@9.1.0-9007199254740993 direct_root/package_manager remote - -"}, 0, 0}},
		"other exact version beside a pre-release past MAX_SAFE_INTEGER": {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "10.0.0-9007199254740993"}}}`, want{nil, 1, 0}},
		"pre-releases past MAX_SAFE_INTEGER after one that differs":      {`{"packageManager": "pnpm@9.1.0-1.9007199254740993", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.1.0-2.9007199254740992"}}}`, want{nil, 1, 0}},
		"pre-release past MAX_SAFE_INTEGER and none":                     {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.1.0-9007199254740993"}}}`, want{nil, 1, 0}},
		"other exact pre-release":                                        {`{"packageManager": "pnpm@9.1.0-1", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.1.0-2"}}}`, want{nil, 1, 0}},
		"other exact version":                                            {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.2.0"}}}`, want{nil, 1, 0}},
		"range satisfied":                                                {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^9.0.0"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"range not satisfied":                                            {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "~9.2.0"}}}`, want{nil, 1, 0}},
		"range not satisfied, onFail warn":                               {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": ">=10", "onFail": "warn"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"union satisfied":                                                {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^8 || ^9"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"union not satisfied":                                            {`{"packageManager": "pnpm@10.0.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^8 || ^9"}}}`, want{nil, 1, 0}},
		"union with an x-range":                                          {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^8 || 9.x"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"union with an x-range not satisfied":                            {`{"packageManager": "pnpm@10.0.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^8 || 9.x"}}}`, want{nil, 1, 0}},
		"range not read":                                                 {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "v9"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"union with a bound past MAX_SAFE_INTEGER":                       {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^9 || ^9007199254740991"}}}`, want{nil, 1, 0}},
		"union with a tilde bound past MAX_SAFE_INTEGER":                 {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^9.0.0 || ~9.9007199254740991"}}}`, want{nil, 1, 0}},
		"devEngines alone with a bound past MAX_SAFE_INTEGER":            {`{"devEngines": {"packageManager": {"name": "pnpm", "version": "~9.9007199254740991"}}}`, want{nil, 1, 0}},
		"an x-range out of order":                                        {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "9.x.3"}}}`, want{nil, 1, 0}},
		"bound past MAX_SAFE_INTEGER":                                    {`{"packageManager": "pnpm@9.9007199254740991.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "~9.9007199254740991"}}}`, want{nil, 1, 0}},
		"pre-release against a range":                                    {`{"packageManager": "pnpm@9.1.0-rc.1", "devEngines": {"packageManager": {"name": "pnpm", "version": "^9.0.0"}}}`, want{nil, 1, 0}},
		"range, onFail warn":                                             {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "^9.0.0", "onFail": "warn"}}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"devEngines bad name":                                            {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": 5}}}`, want{nil, 1, 0}},
		"devEngines bad version":                                         {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": {"name": "pnpm", "version": 9}}}`, want{nil, 1, 0}},
		"devEngines string":                                              {`{"packageManager": "pnpm@9.1.0", "devEngines": {"packageManager": "yarn"}}`, want{[]string{"pnpm@9.1.0 direct_root/package_manager remote - -"}, 0, 0}},
		"devEngines only, bad name, ignore":                              {`{"devEngines": {"packageManager": {"name": "a@b", "version": "4.5.0", "onFail": "ignore"}}}`, want{nil, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseManifest([]byte(test.data))
			got := want{briefs(result), result.Dropped, result.DroppedValues}
			if result.Malformed || !reflect.DeepEqual(got, test.want) {
				t.Errorf("%+v, want %+v (malformed %v)", got, test.want, result.Malformed)
			}
			// A range this table does not evaluate, where Corepack would throw were it not met,
			// lists the pin with a finding rather than dropping it.
			if result.EnginesUnchecked != unchecked[name] {
				t.Errorf("engines unchecked %v, want %v", result.EnginesUnchecked, unchecked[name])
			}
			if len(result.Entries) == 1 && (result.Entries[0].Patched != patchedNo || result.Entries[0].Integrity != "") {
				t.Errorf("patched %q, integrity %q, want 0 and none", result.Entries[0].Patched, result.Entries[0].Integrity)
			}
		})
	}
	// Corepack's JSON.parse refuses a leading byte order mark, so the pin it names is never run.
	for _, data := range []string{`{"packageManager": "yarn@4.5.0"`, `"yarn@4.5.0"`, `null`,
		"\uFEFF" + `{"packageManager": "yarn@4.5.0"}`} {
		if result := parseManifest([]byte(data)); !result.Malformed {
			t.Errorf("%q: %+v, want malformed", data, result)
		}
	}
	// Corepack takes an array as an object with no packageManager and walks on to the parent
	// directory (loadSpec in specUtils.ts at v0.37.0), so it pins nothing and is not malformed.
	for _, data := range []string{`[]`, ` [{"packageManager": "yarn@4.5.0"}]`} {
		if result := parseManifest([]byte(data)); result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%q: %+v, want no pin and not malformed", data, result)
		}
	}
}

// TestPnpmPatchSelectorsUnderAnInlineValueAreNotRead: js-yaml refuses a deeper line after a
// flow collection or a quoted scalar (readBlockMapping's bad indentation at 4.1.0), and reads one
// after a plain scalar as more of it, so selectors indented under `patchedDependencies: {}` are
// not the file's selectors, and the file is not modeled, with no package listed.
func TestPnpmPatchSelectorsUnderAnInlineValueAreNotRead(t *testing.T) {
	tail := "  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\npackages:\n  a@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\nsnapshots:\n  a@1.0.0(patch_hash=abc): {}\n"
	for _, value := range []string{" {}", " []", " ''", " foo"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npatchedDependencies:" + value + "\n" + tail))
		if !unmodeled(got) {
			t.Errorf("patchedDependencies:%s: %+v, want unmodeled with nothing listed", value, got)
		}
	}
	got := parsePnpm([]byte("lockfileVersion: '9.0'\npatchedDependencies: # note\n" + tail))
	if len(got.Entries) != 1 || got.Entries[0].Patched != "" {
		t.Errorf("patchedDependencies with a comment: %+v, want a with patched NULL", got)
	}
}

// TestPnpmPatchedDependenciesRepeatedKey: js-yaml refuses a repeated key in patchedDependencies or
// in one selector's fields, as in every mapping the scanner reads, so the file is malformed.
func TestPnpmPatchedDependenciesRepeatedKey(t *testing.T) {
	tail := "\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n"
	for name, patches := range map[string]string{
		"a repeated hash":     "  a@1.0.0:\n    hash: abc\n    hash: abc\n    path: patches/a.patch\n",
		"a repeated selector": "  a@1.0.0:\n    hash: abc\n  a@1.0.0:\n    hash: abc\n",
	} {
		data := "lockfileVersion: '9.0'\n\npatchedDependencies:\n" + patches + tail
		if result := parsePnpm([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
	data := "lockfileVersion: '9.0'\n\npatchedDependencies:\n  a@1.0.0:\n    hash: abc\n  b@1.0.0:\n    hash: abc\n" + tail
	if result := parsePnpm([]byte(data)); result.Malformed {
		t.Errorf("two selectors with one field each: malformed, want read")
	}
}

// TestAClassicOddIndentIsUnmodeled: Yarn 1's writer indents by two spaces a level and writes no
// indented comment and no line of spaces but an empty block's, so an odd indentation, an indented
// comment or a line of spaces elsewhere is unmodeled, at its line.
func TestAClassicOddIndentIsUnmodeled(t *testing.T) {
	entry := "a@^1:\n  version \"1.0.0\"\n"
	for data, line := range map[string]int{
		"# yarn lockfile v1\n\na@^1:\n   version \"1.0.0\"\n":   4,
		"# yarn lockfile v1\n\na@^1:\n     version \"1.0.0\"\n": 4,
		"# yarn lockfile v1\n\n" + entry + " # note\n":          5,
		"# yarn lockfile v1\n\n" + entry + "   \n":              5,
		"# yarn lockfile v1\n\n" + entry + "  # note\n    \n":   5,
	} {
		if classic := parseYarn([]byte(data)); !classic.FormUnmodeled || classic.ErrorLine != line ||
			len(classic.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled at line %d", data, classic, line)
		}
	}
}

// TestAnEscapeInAPnpmFlowValueIsMalformed: js-yaml 4.1.0 refuses an escape YAML does not define in
// any double-quoted scalar, one in a flow value, after a tab indicator or on an explicit key's
// `:` line included, and a quoted first field on that line is read as a field.
func TestAnEscapeInAPnpmFlowValueIsMalformed(t *testing.T) {
	entry := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\n"
	for _, extra := range []string{"    engines: {node: \"\\q\"}\n", "    os: [\"linux\\q\"]\n",
		"    os:\n    -\t\"linux\\q\"\n", "    os:\n    - [\"linux\\q\"]\n"} {
		if got := parsePnpm([]byte(entry + extra)); !got.Malformed || len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want malformed", extra, got)
		}
	}
	// A backslash outside a double-quoted scalar, in a single-quoted or plain scalar, is text.
	for _, extra := range []string{"    deprecated: 'see \"C:\\queue\"'\n",
		"    deprecated: see \"C:\\queue\"\n"} {
		got := parsePnpm([]byte(entry + extra))
		clean(t, got)
		if len(got.Entries) != 1 {
			t.Errorf("%q: entries = %q, want a", extra, briefs(got))
		}
	}
	explicit := parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n  ? a@1.0.0\n" +
		"  : \"resolution\": {integrity: " + integrityA + "}\n"))
	clean(t, explicit)
	if got := briefs(explicit); len(got) != 1 {
		t.Errorf("entries = %q, want a", got)
	}
}

// TestABerryKeyJsYamlRefusesIsUnmodeled: an indented plain key that is empty or starts with an
// indicator, which the scan does not confirm, makes a Berry yarn.lock unmodeled.
func TestABerryKeyJsYamlRefusesIsUnmodeled(t *testing.T) {
	entry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, extra := range []string{"  : foo\n", "  [a: 1\n", "  @bad: 1\n"} {
		if got := parseYarn([]byte(entry + extra)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled", extra, got)
		}
	}
	clean(t, parseYarn([]byte(entry+"  \"@ok\": 1\n")))
}

// TestAYarnPatchOfAScopeWithAnAt: LOCATOR_REGEX_LOOSE takes `@a@b/pkg` as scope `a@b` and name
// `pkg`, which makeIdent accepts (structUtils.ts at 4.9.2), so the inner reference is what
// follows the name, and an inner `patch:` with no source is refused.
func TestAYarnPatchOfAScopeWithAnAt(t *testing.T) {
	for locator, want := range map[string]string{
		"o@patch:%40a%40b%2Fpkg@npm%3A1.0.0#./o.patch::version=1.0.0&locator=w%40workspace%3A.": "o@1.0.0 -/- remote - - 1",
		"o@patch:%40a%40b%2Fpkg@patch%3Abad#./o.patch::version=1.0.0":                           "o@1.0.0 -/- - - - ",
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		result := parseYarn([]byte(data))
		var got []string
		for _, entry := range result.Entries {
			got = append(got, brief(entry)+" "+entry.Patched)
		}
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s: entries = %q, want %q", locator, got, want)
		}
	}
}

// TestARelativeYarnPatchNeedsItsParent: Yarn 2, 3 and 4 read a relative patch path from the
// parent locator's files and throw without one (loadPatchFiles in patchUtils.ts at 2.4.3, 3.8.7
// and 4.9.2), so a relative patch with no `locator` binding leaves patched NULL, and an absolute
// or project path does not need one.
func TestARelativeYarnPatchNeedsItsParent(t *testing.T) {
	for locator, want := range map[string]string{
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc":                           "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc&locator=w%40workspace%3A.": "1",
		"a@patch:a@npm%3A1.0.0#/abs/a.patch::version=1.0.0&hash=abc":                        "1",
		"a@patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch::version=1.0.0&hash=abc":             "1",
		"a@patch:a@npm%3A1.0.0#/abs/a.patch&./b.patch::version=1.0.0&hash=abc":              "",
		// querystring.parse makes a repeated key an array, which parseSpec does not take as the
		// parent (patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2).
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc&locator=w%40workspace%3A.&locator=w%40workspace%3A.": "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc&locator=w%40workspace%3A.&loc%61tor=x":               "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc&locator=":                                            "",
		// querystring.parse decodes `+` as a space, as url.QueryUnescape does, and parseLocator's
		// loose pattern takes a reference with a space (structUtils.ts at 4.9.2).
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc&locator=w%40workspace%3A.+extra": "1",
		// querystring.parse reads at most 1,000 fields (maxKeys), so a longer binding string is
		// not read past them, and is left unknown.
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&hash=abc" + strings.Repeat("&", 1000) + "locator=w%40workspace%3A.": "",
		"a@patch:a@npm%3A1.0.0#./a.patch::locator=w%40workspace%3A.&version=1.0.0&hash=abc" + strings.Repeat("&", 997):      "1",
		"a@patch:a@npm%3A1.0.0#/abs/a.patch::locator=w%40workspace%3A.&version=1.0.0&hash=abc" + strings.Repeat("&", 998):   "",
		// An empty patch path, which visitPatchPath reads as the parent's directory, leaves the
		// patch unknown.
		"a@patch:a@npm%3A1.0.0#optional!~/ok.patch&::locator=w%40workspace%3A.&version=1.0.0&hash=abc": "",
		"a@patch:a@npm%3A1.0.0#&~/ok.patch::locator=w%40workspace%3A.&version=1.0.0&hash=abc":          "",
		// Only the majors that wrote the file are read: Yarn 4 takes `~` as a file name and Yarn
		// 3 `fix!`, so neither is empty, and both are required.
		"a@patch:a@npm%3A1.0.0#~::locator=w%40workspace%3A.&version=1.0.0&hash=abc":                    "1",
		"a@patch:a@npm%3A1.0.0#~/ok.patch&optional!::locator=w%40workspace%3A.&version=1.0.0&hash=abc": "",
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		var got []string
		for _, entry := range parseYarn([]byte(data)).Entries {
			got = append(got, entry.Patched)
		}
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s: patched = %q, want %q", locator, got, want)
		}
	}
	locator := "a@patch:a@npm%3A1.0.0#./fix!::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
	data := "__metadata:\n  version: 6\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
		locator + "\"\n"
	if entries := parseYarn([]byte(data)).Entries; len(entries) != 1 || entries[0].Patched != "1" {
		t.Errorf("Yarn 3 with ./fix!: %+v, want patched 1", entries)
	}
}

// TestAYarnPatchParentNoFetcherSupportsIsUnknown: Yarn 2, 3 and 4 fetch a patch's parent locator
// before they read any patch file, whatever its path (loadPatchFiles in patchUtils.ts at 2.4.3,
// 3.8.7 and 4.9.2), and MultiFetcher throws FETCHER_NOT_FOUND for one no fetcher supports. An
// `npm:` parent is supported only with a selector semver.valid accepts (NpmSemverFetcher and
// NpmHttpFetcher), and the table reads only a workspace parent and an `npm:` parent with such a
// selector and either no `::` or an `__archiveUrl` binding, so any other parent leaves patched
// NULL.
func TestAYarnPatchParentNoFetcherSupportsIsUnknown(t *testing.T) {
	for locator, want := range map[string]string{
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40npm%3Anot-a-version":                                                     "",
		"a@patch:a@npm%3A1.0.0#/abs/a.patch::version=1.0.0&locator=app%40npm%3Anot-a-version":                                                  "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40npm%3A1.0":                                                               "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40foo%3Abar":                                                               "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40file%3A.%2Fvendor":                                                       "",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40npm%3A1.0.0%3A%3A__archiveUrl%3Dhttps%253A%252F%252Fe.example%252Fa.tgz": "1",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40npm%3A1.0.0":                                                             "1",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40npm%3A1.0.0-rc.1%2Bb":                                                    "1",
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40workspace%3Apackages%2Fa":                                                "1",
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		var got []string
		for _, entry := range parseYarn([]byte(data)).Entries {
			got = append(got, entry.Patched)
		}
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s: patched = %q, want %q", locator, got, want)
		}
	}
}

// TestBerryMetadataForms: `__metadata` with a comment after its colon marks a Berry file, and only
// a `version` directly under it is the lockfile's version.
func TestBerryMetadataForms(t *testing.T) {
	entry := "\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	got := parseYarn([]byte("__metadata\t:\t# format\n  version: 8\n" + entry))
	if len(got.Entries) != 1 || got.Entries[0].LockfileVersion != "8" {
		t.Errorf("comment after the colon: %+v, want a at version 8", got.Entries)
	}
	got = parseYarn([]byte("__metadata:\n  version: 4\n  extra:\n    version: 8\n" + entry))
	if len(got.Entries) != 1 || got.Entries[0].LockfileVersion != "4" {
		t.Errorf("nested version: %+v, want a at version 4", got.Entries)
	}
}

// TestMoreBerryFormsJsYamlRefusesAreUnmodeled: a line dedented between two open levels, a quoted
// key with text after its closing quote, a column-0 plain header that starts with an indicator,
// and a plain value that starts with one are unmodeled, and a quoted key with a bad escape, which
// js-yaml refuses wherever it is, is malformed.
func TestMoreBerryFormsJsYamlRefusesAreUnmodeled(t *testing.T) {
	entry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, data := range []string{
		entry + "  foo:\n    bar:\n   baz: 1\n",
		entry + "  peerDependencies:\n    \"b\\q\": \"*\"\n",
		entry + "  peerDependencies:\n    \"b: \"*\"\n",
		"__metadata:\n  version: 8\n\n@a/b@npm:^1:\n  version: 1.0.0\n  resolution: \"@a/b@npm:1.0.0\"\n",
		"__metadata:\n  version: 8\n\n[a@npm:^1:\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
		entry + "  languageName: @node\n",
		entry + "  languageName: ]\n",
		// js-yaml's white space is a space or a tab, so a no-break space is content.
		entry + "  \u00a0\n",
	} {
		// Only the bad escape is refused whatever surrounds it, and the rest are unmodeled.
		result := parseYarn([]byte(data))
		if escape := strings.Contains(data, "\\q"); escape && (!result.Malformed || len(result.Entries) != 0) {
			t.Errorf("%q: %+v, want malformed", data, result)
		} else if !escape && !unmodeled(result) {
			t.Errorf("%q: %+v, want unmodeled", data, result)
		}
	}
	for _, data := range []string{entry + "  foo:\n    bar:\n  baz: 1\n", entry + "  languageName: node\n",
		entry + "  peerDependencies:\n    \"b\\x41\": \"*\"\n"} {
		got := parseYarn([]byte(data))
		clean(t, got)
		if len(got.Entries) != 1 {
			t.Errorf("%q: entries = %q, want a", data, briefs(got))
		}
	}
}

// TestUnicodeSpaceIsNotYamlWhiteSpace: js-yaml 3.14.1 and 4.1.0 take only a space or a tab as
// white space (is_WHITE_SPACE), and Yarn 1.22.22's lexer skips only a space, so a no-break or
// other Unicode space in a value, key or header, or on a line of its own, is content: the file is
// malformed, or the value keeps it. Yarn 1's writer writes none bare, so in Classic one is
// unmodeled, and pnpm and Yarn's install state, which write none either, are not modeled where
// js-yaml would refuse one.
func TestUnicodeSpaceIsNotYamlWhiteSpace(t *testing.T) {
	pnpm := func(version, resolution, snapshot string) string {
		return "lockfileVersion: '9.0'" + version + "\n\npackages:\n\n  a@1.0.0:\n    resolution:" +
			resolution + "\n\nsnapshots:\n\n  a@1.0.0" + snapshot + "\n"
	}
	integrity := " {integrity: " + integrityA + "}"
	for _, space := range []string{"\u00a0", "\u1680", "\u2000", "\u200a", "\u2028", "\u2029",
		"\u3000", "\ufeff"} {
		for name, data := range map[string]string{
			"version":           pnpm(space, integrity, ": {}"),
			"flow mapping":      pnpm("", integrity+space, ": {}"),
			"block mapping":     pnpm("", " "+space+"\n      integrity: "+integrityA, ": {}"),
			"snapshot key":      pnpm("", integrity, "(patch_hash=abc): {}"+space),
			"snapshot comment":  pnpm("", integrity, ": {}"+space+"# c"),
			"snapshot text":     pnpm("", integrity, ": {}"+space+"x"),
			"ascii text":        pnpm("", integrity, ": {} extra"),
			"flow comment":      pnpm("", " {integrity: "+integrityA+"}"+space+"# c", ": {}"),
			"a line of its own": pnpm("", integrity, ": {}") + "  " + space + "\n",
			"a line, no indent": pnpm("", integrity, ": {}") + space + "\n",
		} {
			if got := parsePnpm([]byte(fill(data))); !unmodeled(got) {
				t.Errorf("pnpm %s %q: %+v, want unmodeled", name, space, got)
			}
		}
		got := parsePnpm([]byte(pnpm("", " {"+space+"integrity: "+integrityA+"}", ": {}")))
		if len(got.Entries) != 1 || got.Entries[0].Integrity != "" {
			t.Errorf("pnpm key %q: %+v, want a with no integrity", space, got.Entries)
		}
		for name, data := range map[string]string{
			"skipped then a list": "layoutVersion: 5\nskipped: " + space + "\n  - a@1.0.0\n",
			"an empty list":       "layoutVersion: 5\nskipped: []" + space + "\n",
			"a quoted item":       "skipped:\n  - 'a@1.0.0'" + space + "\n",
			"an indented line":    "layoutVersion: 5\nskipped: []\n  " + space + "\n",
		} {
			// js-yaml refuses each, and the scan reads none of them, a `skipped` value that is
			// neither a list nor a value pnpm's Set refuses included.
			if got := parsePnpmModules([]byte(data)); !unmodeled(got) {
				t.Errorf(".modules.yaml %s %q: %+v, want unmodeled", name, space, got)
			}
		}
		plain := parsePnpmModules([]byte("skipped:\n  - a@1.0.0" + space + "\n"))
		if _, skipped := plain.SkippedKeys["a@1.0.0"]; plain.Malformed || skipped {
			t.Errorf(".modules.yaml plain item %q: %+v, want a@1.0.0 not skipped", space, plain)
		}
		entry := "  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
		for name, data := range map[string]string{
			"explicit header": "__metadata:\n  version: 8\n\n? \"a@npm:1.0.0\"" + space + "\n:\n" + entry,
			"state version":   "",
		} {
			if name == "state version" {
				if got := parseYarnState([]byte("__metadata:\n  version: 1" + space +
					"\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n")); !unmodeled(got) ||
					got.ErrorLine != 2 {
					t.Errorf(".yarn-state.yml version %q: %+v, want unmodeled at line 2", space, got)
				}
				continue
			}
			if got := parseYarn([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
				t.Errorf("yarn.lock %s %q: %+v, want unmodeled", name, space, got)
			}
		}
		if got := parseYarnState([]byte("__metadata:\n  version: 1\n  " + space +
			"\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n")); !unmodeled(got) {
			t.Errorf(".yarn-state.yml indented line %q: %+v, want unmodeled", space, got)
		}
		got = parseYarn([]byte("__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0" + space +
			"\n  resolution: \"a@npm:1.0.0\"\n"))
		if len(got.Entries) != 0 {
			t.Errorf("yarn.lock version %q: %+v, want a not listed", space, got.Entries)
		}
		classic := "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" +
			"  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#" +
			"1111111111111111111111111111111111111111\"\n"
		// Yarn 1's writer quotes a string with any space JavaScript's `\s` matches, so one in a
		// bare header is unmodeled too.
		for name, data := range map[string]string{"a line of its own": classic + "  " + space + "\n",
			"after a value":  strings.Replace(classic, "\"1.0.0\"", "\"1.0.0\""+space, 1),
			"before a value": strings.Replace(classic, "\"1.0.0\"", space+"\"1.0.0\"", 1),
			"in a header":    strings.Replace(classic, "a@^1.0.0:", "a@^1.0.0"+space+":", 1)} {
			if got := parseYarn([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
				t.Errorf("classic %s %q: %+v, want unmodeled", name, space, got)
			}
		}
	}
}

// TestAFlowCollectionMayHaveProperties: js-yaml reads an anchor or a tag before a flow node, an
// alias as a node, and an anchor's name to white space or a flow indicator.
func TestAFlowCollectionMayHaveProperties(t *testing.T) {
	if !yamlLineCloses("resolution: {tarball: &x 'b #c'}") {
		t.Errorf("a quoted scalar after an anchor: refused, want read")
	}
	// js-yaml throws for a tag its schema doesn't know, and pnpm writes none, so a tag is refused.
	// A `:` is a value indicator only before a space, the end or a flow indicator, or right after
	// a quoted key, and otherwise is part of a plain scalar.
	for raw, want := range map[string]bool{"{a: &x [b]}": true, "{a: &x}": true, "[!t {a: b}]": false,
		"[!<tag:yaml.org,2002:seq> [a]]": false, "{a: *x}": true, "{a: &x [b]} y": false, "{} x": false,
		"{a: &x 'b #c'}": true, "{a: b:'c}": true, "{\"a\":b}": true, "{a: [b]} # c": false,
		"{\"k\" :\"unclosed}": false, "{\"k\" :'v #1'}": true, "{[1]:\"v\"}": true, "{\"a\"#c}": false,
		"{a: & [b]}": false, "{a: &}": false, "{a: *}": false, "[*, a]": false, "[! foo]": false} {
		if got := yamlFlowCloses(raw); got != want {
			t.Errorf("%q: %v, want %v", raw, got, want)
		}
	}
}

// TestClassicLinesAreTheWritersForms: a Classic line is read only in a form Yarn 1.22.22's
// stringify.js writes, so a key or value quoted where shouldWrapKey does not wrap it, or bare where
// it does, a field with a colon or no value, several keys on a value, a second value, and a
// quoted string JSON.stringify would write otherwise, are unmodeled.
func TestClassicLinesAreTheWritersForms(t *testing.T) {
	classic := "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" +
		"  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#" +
		"1111111111111111111111111111111111111111\"\n"
	for _, line := range []string{"  1 \n", "  true \n", "  false \n", "  \f\n", "  \v\n",
		"  @x \"1\"\n", "  trueish \"1\"\n", "  1x \"1\"\n", "falsey@^1:\n  version \"1\"\n",
		"  x \"1\n", "  x \"\\q\"\n", "  x \"a\x01\"\n", "  x \"\\u0041\"\n", "  x \"\\/\"\n",
		"  /x 2\n", "  x \"plain\"\n", "  \"x\" \"1\"\n", "  x 1.5\n", "  x 01\n",
		"b@^1.0.0, trueish@^1.0.0:\n  version \"1\"\n", "b@^1.0.0, 2:\n  version \"1\"\n",
		"b@^1.0.0,:\n  version \"1\"\n", "b@^1.0.0,c@^1.0.0:\n  version \"1\"\n",
		"  version 1.0.0\n", "  x \"1\" 2\n", "  x \"1\", y\n", "  x \"1\":\n", "  x\n",
		"  \"\" \"1\"\n", "  x \"1\" y \"2\"\n", "  x: :\n", "  x: 1 2\n", "  x: 1\n",
		"  x, y \"1\"\n", "  x:\"1\"\n", "  x : \"1\"\n", "  x  \"1\"\n", "  x \"1\" \n"} {
		if got := parseYarn([]byte(classic + line)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled", line, got)
		}
	}
	for _, line := range []string{"  x \"\"\n", "  x true\n", "  x 12\n", "  x \"a\\nb\\u0001\"\n",
		"  x, y:\n    z \"1\"\n", "  \"@s/x\" \"^1.0.0\"\n", "  x plain\n"} {
		if got := parseYarn([]byte(classic + line)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%q: %+v, want a", line, got)
		}
	}
}

// TestTheYarnLockNpmWrites: npm 7.0.0 to 9.0.0 rewrite a yarn.lock with every key but
// `dependencies` and `optionalDependencies` and every value as JSON.stringify writes it (toString
// in arborist's yarn-lock.js at v7.0.0, v7.24.2 and v8.19.4, the file of v9.0.0), and Yarn 1's
// lexer reads a quoted string as it does a bare one. A line in neither that form nor Yarn's, and a
// file that mixes the two, stays unmodeled.
func TestTheYarnLockNpmWrites(t *testing.T) {
	const top = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n"
	first := "\"@s/a@^1.0.0\", \"@s/a@1\":\n" +
		"  \"integrity\" \"" + integrityA + "\"\n" +
		"  \"resolved\" \"https://registry.npmjs.org/@s/a/-/a-1.0.0.tgz\"\n" +
		"  \"version\" \"1.0.0\"\n"
	const second = "\n\"my-b@npm:b\":\n  \"resolved\" \"file:vendor/b.tgz\"\n  \"version\" \"2.0.0\"\n"
	const blocks = "  dependencies:\n    \"b\" \"^2.0.0\"\n    \"true\" \"*\"\n" +
		"  optionalDependencies:\n    \"c\" \"\"\n"
	for name, data := range map[string]string{"LF": top + first + blocks + second,
		"CR LF": strings.ReplaceAll(top+first+blocks+second, "\n", "\r\n"), "no blocks": top + first + second} {
		got := parseYarn([]byte(data))
		if got.FormUnmodeled || got.Malformed || len(got.Entries) != 2 || got.Dropped != 0 || got.DroppedValues != 0 {
			t.Errorf("%s: %+v, want two rows and nothing dropped", name, got)
			continue
		}
		a, b := got.Entries[0], got.Entries[1]
		if a.Name != "@s/a" || a.Version != "1.0.0" || a.Integrity != integrityA || a.Host != "registry.npmjs.org" ||
			b.Name != "b" || b.Version != "2.0.0" || b.Kind != kindLocal {
			t.Errorf("%s: %+v and %+v, want @s/a 1.0.0 from the registry and b 2.0.0, local", name, a, b)
		}
	}
	// A dependency npm could give no version, resolved or integrity is its header alone, which has
	// no version to list.
	for name, data := range map[string]string{"between entries": top + first + "\n\"x@^1.0.0\":\n" + second,
		"at the end": top + first + second + "\n\"x@^1.0.0\":\n"} {
		if got := parseYarn([]byte(data)); got.FormUnmodeled || len(got.Entries) != 2 || got.Dropped != 1 {
			t.Errorf("a header alone, %s: %+v, want two rows and one dropped", name, got)
		}
	}
	for _, line := range []string{"  version \"1.0.0\"\n", "  \"version\" 1.0.0\n", "  \"version\" 1\n",
		"  \"x\" true\n", "  \"x\" \"1\"\n", "  \"name\" \"a\"\n", "  \"dependencies\":\n    \"b\" \"1\"\n", "  dependencies:\n",
		"  dependencies:\n    b \"1\"\n", "  dependencies:\n    \"b\" x\n", "  dependencies:\n    \n",
		"  dependencies, optionalDependencies:\n    \"b\" \"1\"\n", "  other:\n    \"b\" \"1\"\n",
		"  dependencies:\n    \"b\":\n      \"c\" \"1\"\n", "  \"version\" \"1.0.0\" \n", "  \"version\": \"1.0.0\"\n",
		"  \"version\"  \"1.0.0\"\n", "  \"version\", \"resolved\" \"1\"\n", "  \"version\" \"\\u0041\"\n",
		"b@^1.0.0:\n  \"version\" \"1.0.0\"\n", "\"b@^1.0.0\",\"b@1\":\n  \"version\" \"1.0.0\"\n",
		"\n  \"version\" \"1.0.0\"\n", "\"b\" \"1\"\n"} {
		// The line reported is where the form that reads further stops.
		if got := parseYarn([]byte(top + first + line)); !got.FormUnmodeled || len(got.Entries) != 0 || got.ErrorLine < 9 {
			t.Errorf("%q: %+v, want unmodeled at the line or its block", line, got)
		}
	}
}

// TestALongYarnPatchPathListStaysInBudget: a Berry yarn.lock at the size cap whose one locator
// lists patch paths up to the cap is read without a slice of every path for each reading, so the
// parse stays within maxParseAllocation.
func TestALongYarnPatchPathListStaysInBudget(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	paths := strings.Repeat("&a", (maxLockfileSize-1024)/4)
	locator := "a@patch:a@npm%3A1.0.0#./p" + paths + "::version=1.0.0&hash=abc&locator=w%40workspace%3A."
	// stringifySyml writes a header longer than 1,024 characters as an explicit key.
	data := []byte("__metadata:\n  version: 8\n\n? \"" + locator + "\"\n:\n  version: 1.0.0\n  resolution: \"" +
		locator + "\"\n")
	if len(data) > maxLockfileSize {
		t.Fatalf("fixture is %d bytes, over the cap", len(data))
	}
	result, allocated := allocatedBy(parseYarn, data)
	t.Logf("%.1f MiB allocated", float64(allocated)/(1<<20))
	// The patch list is read, not refused early: a's row is listed with its patch decided.
	if len(result.Entries) != 1 || result.Entries[0].Name != "a" || result.Entries[0].Patched != "1" {
		t.Errorf("entries = %+v, want a listed with patched 1", result.Entries)
	}
	if allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
}

// TestRound20FieldForms: spaces after a list dash are skipped before a quoted item, a dash, `?`
// or `:` before a tab is an indicator, and a patchedDependencies line with no key at a field's
// level is refused.
func TestRound20FieldForms(t *testing.T) {
	for item, key := range map[string]string{"-  \"a@1.0.0\"": "a@1.0.0", "-  \"a@1.0.0 #1\"": "a@1.0.0 #1"} {
		modules := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\n  " + item + "\n"))
		if _, skipped := modules.SkippedKeys[key]; modules.Malformed || modules.CommentLines != 0 || !skipped {
			t.Errorf(".modules.yaml %q: %+v, want %s skipped", item, modules, key)
		}
	}
	// js-yaml takes a tab after a list item's dash as separation before a scalar.
	tabbed := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\n  -\tfsevents@2.3.3\n"))
	if _, skipped := tabbed.SkippedKeys["fsevents@2.3.3"]; tabbed.Malformed || !skipped {
		t.Errorf(".modules.yaml with a tab after the dash: %+v, want fsevents skipped", tabbed)
	}
	for _, item := range []string{"-\tx", "?\tx", ":\tx"} {
		if yamlStringItem(item) {
			t.Errorf("yamlStringItem(%q) = true, want false", item)
		}
	}
	tail := "\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n\nsnapshots:\n\n  a@1.0.0(patch_hash=abc): {}\n"
	if got := parsePnpm([]byte("lockfileVersion: '9.0'\n\npatchedDependencies:\n  a@1.0.0:\n" +
		"    hash: abc\n    stray\n" + tail)); !unmodeled(got) {
		t.Errorf("a field line with no key: %+v, want unmodeled", got)
	}
}

// TestSolRound25Inputs: an empty flow item between commas is refused without a panic, a trailing
// comma is read, a key with no colon is a member with a null value, and a Yarn patch path whose dot
// segments resolve to a directory leaves the patch unknown.
func TestSolRound25Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: "
	for resolution, want := range map[string]string{
		"{, tarball: https://example.com/a.tgz}":                        "malformed",
		"{integrity: " + integrityA + ",, tarball: https://x.example/}": "malformed",
		"{integrity: " + integrityA + ", }":                             "",
		"{integrity: " + integrityA + ",}":                              "",
		"{integrity: " + integrityA + ",,}":                             "malformed",
		"{,}":                                                           "malformed",
		"{,,}":                                                          "malformed",
		"{ , }":                                                         "malformed",
		"{tarball: https://example.com/a.tgz, integrity}":               "example.com",
		"{tarball: https://example.com/a.tgz, \"integrity\"}":           "example.com",
	} {
		got := parsePnpm([]byte(head + resolution + "\n"))
		switch {
		case want == "malformed" && !unmodeled(got):
			t.Errorf("%s: %+v, want unmodeled", resolution, got)
		case want != "malformed" && (got.Malformed || len(got.Entries) != 1 || got.Entries[0].Host != want):
			t.Errorf("%s: %+v, want host %q", resolution, got, want)
		}
	}
	for _, paths := range []string{"~/.", "~/..", "optional!~/.", "~/a/..", "./.", "..", "../..", "a/.."} {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		if entries := parseYarn([]byte(data)).Entries; len(entries) != 1 || entries[0].Patched != "" {
			t.Errorf("%s: %+v, want patched NULL", paths, entries)
		}
	}
}

// TestCodeRabbitRound26Inputs: querystring decodes a binding with a bad escape leniently, an npm
// patch path naming a directory is unknown, a dedented comment ends a block scalar, a repeated
// `.modules.yaml` key behind a block scalar is refused, and a later empty `__metadata` replaces
// the first, as Yarn's js-yaml with `json: true` reads it.
func TestCodeRabbitRound26Inputs(t *testing.T) {
	for reference, want := range map[string]string{
		"patch:a@file%3A../a.tgz#./a.patch::version=1.0.0&note%zz=x":   "1.0.0",
		"patch:a@file%3A../a.tgz#./a.patch::versio%6e=1.0.0&note%zz=x": "1.0.0",
		"patch:a@file%3A../a.tgz#./a.patch::version%zz=1.0.0":          "",
		"patch:a@file%3A../a.tgz#./a.patch::vers+ion=1.0.0":            "",
	} {
		if got := patchedVersion(reference); got != want {
			t.Errorf("patchedVersion(%q) = %q, want %q", reference, got, want)
		}
	}
	// The installed row is listed whatever the other bindings hold.
	state := "__metadata:\n  version: 1\n\n\"a@patch:a@file%3A../a.tgz#./a.patch::version=1.0.0&" +
		"note%zz=x\":\n  locations:\n    - \"node_modules/a\"\n"
	if got := parseYarnState([]byte(state)); got.Malformed || len(got.Entries) != 1 {
		t.Errorf(".yarn-state.yml patch with a bad escape: %+v, want a listed", got)
	}
	// Node reads `\` as a separator on Windows only.
	withWindowsPaths(t, true)
	// Read as npm's hidden lockfile, whose patch records read NULL whatever the path, since no
	// npm file says a record was applied.
	for patchPath, want := range map[string]string{".": "", "./": "", "a/..": "", "..": "", "/": "",
		`.\`: "", `a\..`: "", "a.patch": "", `dir\a.patch`: ""} {
		record := `{"integrity": "` + integrityA + `", "path": "` + strings.ReplaceAll(patchPath, `\`, `\\`) + `"}`
		result := parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`))
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("npm patch path %q: patched = %q, want %q", patchPath, got, want)
		}
	}
	block := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    deprecated: |\n      text\n" +
		"     # note\n    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(block)); got.Malformed || len(got.Entries) != 1 || got.CommentLines != 0 {
		t.Errorf("a dedented comment after a block scalar: %+v, want a listed", got)
	}
	notComment := strings.Replace(block, "     # note", "     note", 1)
	if got := parsePnpm([]byte(notComment)); !unmodeled(got) {
		t.Errorf("a dedented line after a block scalar: %+v, want unmodeled", got)
	}
	modules := "layoutVersion: 5\nnote: |\n  a\nnote: |\n  b\nskipped:\n  - a@1.0.0\n"
	if got := parsePnpmModules([]byte(modules)); !got.Malformed {
		t.Errorf(".modules.yaml repeated key behind a block scalar: %+v, want malformed", got)
	}
	once := "layoutVersion: 5\nnote: |\n  a\nskipped:\n  - a@1.0.0\n"
	if got := parsePnpmModules([]byte(once)); got.Malformed || len(got.SkippedKeys) != 1 {
		t.Errorf(".modules.yaml with one block scalar: %+v, want a@1.0.0 skipped", got)
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n" +
		"\n__metadata:\n"
	if got := parseYarn([]byte(berry)); !unmodeled(got) || got.ErrorLine != 8 || len(got.Entries) != 0 {
		t.Errorf("Berry with a later empty __metadata: %+v, want unmodeled at line 8", got)
	}
	replaced := strings.Replace(berry, "\n__metadata:\n", "\n__metadata:\n  version: 6\n", 1)
	if got := parseYarn([]byte(replaced)); got.Malformed || len(got.Entries) != 1 ||
		got.Entries[0].LockfileVersion != "6" {
		t.Errorf("Berry with a later __metadata version: %+v, want a at version 6", got)
	}
}

// TestSolRound26Inputs: pnpm's writer emits a block scalar for any multi-line string, such as a
// peer range, so one is read on a field the table doesn't read and is js_lockfile_form_unmodeled
// where it would be a value the table reports.
func TestSolRound26Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\n"
	entry := "packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	// A 9.0 lockfile with a top-level dependency map is unmodeled whatever its value, so the v5
	// importer case is a 5.4 lockfile, whose inline version is read.
	v5 := func(value string) string {
		return "lockfileVersion: 5.4\n\ndependencies:\n  a: " + value + "\n\npackages:\n\n  /a/1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n"
	}
	if got := parsePnpm([]byte(v5("1.0.0"))); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("v5 importer, inline: %+v, want a listed", got)
	}
	for name, data := range map[string]string{
		"peer range": entry + "    peerDependencies:\n      b: |-\n        >=1\n        <3\n",
		"specifier": "importers:\n\n  .:\n    dependencies:\n      a:\n        specifier: |-\n" +
			"          >=1\n          <3\n        version: 1.0.0\n\n" + entry,
		"unknown top-level key": "note: |\n  text\n\n" + entry,
	} {
		got := parsePnpm([]byte(head + data))
		if got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want a listed", name, got)
		}
	}
	for name, data := range map[string]string{
		"version":        entry + "    version: |-\n      1.0.0\n",
		"dev":            entry + "    dev: |-\n      true\n",
		"importer":       "importers:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: |-\n          1.0.0\n\n" + entry,
		"v5 importer":    v5("|-\n    1.0.0"),
		"package key":    "packages:\n\n  a@1.0.0: |-\n    text\n",
		"lockfile ver":   "lockfileVersion: |-\n  '9.0'\n\n" + entry,
		"section":        "packages: |-\n  text\n",
		"explicit field": "packages:\n\n  ? a@1.0.0\n  : version: |\n      2.0.0\n    resolution: {integrity: " + integrityA + "}\n",
	} {
		if !strings.HasPrefix(data, "lockfileVersion") {
			data = head + data
		}
		if got := parsePnpm([]byte(data)); !unmodeled(got) {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
}

// TestGrokRound27Inputs: js-yaml ends a plain scalar at a `#` only after white space, so
// `true#note` is the string "true#note", which pnpm reads as truthy. A boolean field the table
// reports is read only from a YAML boolean or null, and another value, which pnpm never writes, is
// js_lockfile_form_unmodeled. A declared version with a `#` in it, which names no package, is
// refused rather than missed. Yarn 1's lexer starts a comment only at a token,
// so a `#` inside an unquoted string is part of it.
func TestGrokRound27Inputs(t *testing.T) {
	head := "lockfileVersion: '6.0'\n\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, field := range []string{"requiresBuild: true#note", "patched: true#note", "dev: true#note",
		"requiresBuild: 'false'", "requiresBuild: yes", "requiresBuild: 1", "dev: [true]",
		"requiresBuild:\n      a: b"} {
		if got := parsePnpm([]byte(head + "    " + field + "\n")); !got.FormUnmodeled || got.Malformed || len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want js_lockfile_form_unmodeled", field, got)
		}
	}
	for field, install := range map[string]string{"requiresBuild: True": installScriptYes,
		"requiresBuild: TRUE": installScriptYes, "requiresBuild: false": installScriptNo,
		"requiresBuild: null": installScriptNo, "requiresBuild: ~": installScriptNo,
		"requiresBuild:": installScriptNo} {
		got := parsePnpm([]byte(head + "    " + field + "\n"))
		if got.Malformed || len(got.Entries) != 1 || got.Entries[0].InstallScript != install {
			t.Errorf("%q: %+v, want install script %q", field, got, install)
		}
	}
	importer := "lockfileVersion: '6.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: ^1\n        version: 1.0.0#note\n\npackages:\n\n  /a@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(importer)); !unmodeled(got) {
		t.Errorf("importer version with a #: %+v, want unmodeled", got)
	}
	v5 := "lockfileVersion: 5.4\n\ndependencies:\n  a: 1.0.0#note\n\npackages:\n\n  /a/1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(v5)); !unmodeled(got) {
		t.Errorf("top-level version with a #: %+v, want unmodeled", got)
	}
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n  foo@1.0.0:\n    resolution: {integrity: " +
		integrityB + "}\nsnapshots:\n  cfg@1.0.0:\n    dependencies:\n      foo: 1.0.0#note\n" +
		"  foo@1.0.0: {}\n---\nlockfileVersion: '9.0'\n"
	if got := parsePnpm([]byte(setup)); !unmodeled(got) {
		t.Errorf("setup dependency version with a #: %+v, want unmodeled", got)
	}
	// A git URL's fragment is kept.
	git := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: git+https://example.com/a.git#abc\n        version: git+https://example.com/a.git#abc\n"
	if got := parsePnpm([]byte(git)); got.Malformed {
		t.Errorf("git importer version: %+v, want read", got)
	}
	classic := "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n  integrity " + integrityA + "#note\n"
	got := parseYarn([]byte(classic))
	if got.Malformed || got.CommentLines != 0 || len(got.Entries) != 1 || got.Entries[0].Integrity != "" ||
		got.DroppedValues != 1 {
		t.Errorf("Classic # inside an unquoted string: %+v, want the integrity dropped and no comment", got)
	}
}

// TestSolRound27Inputs: arborist resolves an npm patch path, which drops a trailing slash, and
// Yarn on Windows, as these cases are read, turns a patch path's backslashes into slashes (npath.toPortablePath in
// parseSpec at 4.9.2), so `~/a\..` names the project's directory there.
func TestSolRound27Inputs(t *testing.T) {
	withWindowsPaths(t, true)
	for patchPath, want := range map[string]string{"a.patch/": "", "dir/a.patch//": "",
		"./": "", "C:\\\\": "", "a/../": ""} {
		record := `{"integrity": "` + integrityA + `", "path": "` + patchPath + `"}`
		result := parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`))
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("npm patch path %q: patched = %q, want %q", patchPath, got, want)
		}
	}
	for _, paths := range []string{"~/a%5C..", "optional!~/a%5C..", "~%5C.", ".%5C"} {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		if entries := parseYarn([]byte(data)).Entries; len(entries) != 1 || entries[0].Patched != "" {
			t.Errorf("%s: %+v, want patched NULL", paths, entries)
		}
	}
	// `~\a.patch` is a project path on Windows and a relative one elsewhere, which needs a parent.
	locator := "a@patch:a@npm%3A1.0.0#~%5Ca.patch::version=1.0.0&hash=abc"
	data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
		locator + "\"\n"
	if got := patchedColumn(parseYarn([]byte(data))); !reflect.DeepEqual(got, []string{patchedYes}) {
		t.Errorf("~\\a.patch with no parent on Windows: patched = %q, want applied", got)
	}
	withWindowsPaths(t, false)
	if entries := parseYarn([]byte(data)).Entries; len(entries) != 1 || entries[0].Patched != "" {
		t.Errorf("~\\a.patch with no parent: %+v, want patched NULL", entries)
	}
}

// TestCodeRabbitRound27Inputs: js-yaml takes a leading blank line's spaces as a block scalar's
// content indentation until a content line sets it, Yarn reads a quoted `"__metadata"` as the same
// key, and a Classic file whose lexer fails is read by Yarn's js-yaml fallback, so a tab in it
// leaves the rows undecided.
func TestCodeRabbitRound27Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(head + "    deprecated: |\n        \n      text\n")); !unmodeled(got) {
		t.Errorf("content shallower than a leading blank line: %+v, want unmodeled", got)
	}
	if got := parsePnpm([]byte(head + "    deprecated: |\n      \n      text\n")); got.Malformed ||
		len(got.Entries) != 1 {
		t.Errorf("content at a leading blank line's spaces: %+v, want a listed", got)
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n" +
		"\n\"__metadata\":\n  version: 11\n"
	if got := parseYarn([]byte(berry)); !got.Unsupported || len(got.Entries) != 0 {
		t.Errorf("Berry with a quoted later __metadata: %+v, want unsupported", got)
	}
	quotedOnly := "'__metadata':\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	if got := parseYarn([]byte(quotedOnly)); got.Malformed || len(got.Entries) != 1 {
		t.Errorf("Berry with a quoted __metadata: %+v, want a listed", got)
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"tab before":             {"# yarn lockfile v1\n\na@^1:\t\n version: \"1.0.0\"\n", 3},
		"tab after":              {"# yarn lockfile v1\n\na@^1:\n version: \"1.0.0\"\nb@^1:\t\n  version \"1.0.0\"\n", 4},
		"odd spaces with no tab": {"# yarn lockfile v1\n\na@^1:\n version: \"1.0.0\"\n", 4},
	} {
		if got := parseYarn([]byte(test.data)); !got.FormUnmodeled || got.ErrorLine != test.line {
			t.Errorf("Classic %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestGeminiRound27Inputs: no writer of these files emits an anchor, alias or tag, so one where a
// node starts is refused in .modules.yaml and not modeled in pnpm-lock.yaml and .yarn-state.yml,
// as is a flow collection still open at a line's end and a block scalar where a value is read, a
// block scalar is read as a list item, a later `__metadata` replaces the first however it is
// written, a line still deeper than the key after a comment that ends a block scalar is refused,
// and a block resolution value is one plain scalar.
func TestGeminiRound27Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, data := range map[string]string{
		"anchored section":   "lockfileVersion: '9.0'\npackages: &x |\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		"tagged section":     "lockfileVersion: '9.0'\npackages: !!str |\n  a@1.0.0:\n",
		"anchored key":       head + "    &k extra: 1\n",
		"alias value":        head + "    extra: *k\n",
		"tagged list item":   head + "    os:\n      - !!str darwin\n",
		"flow list open":     head + "    extra:\n      - {a: 1\n        }#note\n",
		"flow list open [":   head + "    extra:\n      - [a: 1\n        ]#note\n",
		"deep version":       "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n          specifier: ^1\n          version: |-\n            1.0.0\n",
		"after a comment":    "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: |-\n          >=1\n         # comment\n          version: 1.0.0\n" + head[len("lockfileVersion: '9.0'\n"):],
		"resolution a: b: c": "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      integrity: " + integrityA + "\n      a: b: c\n",
		"resolution colon":   "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      integrity: " + integrityA + "\n      tarball: https://x.example/a:\n",
		"resolution tab":     "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      integrity: " + integrityA + "\n      a: b:\tc\n",
	} {
		got := parsePnpm([]byte(data))
		if !unmodeled(got) {
			t.Errorf("pnpm %s: %+v, want unmodeled", name, got)
		}
	}
	// js-yaml reads a flow collection that starts a line as a complex key, a form pnpm never
	// writes, so the line is unmodeled whether or not its value closes on it.
	if got := parsePnpm([]byte(head + "    extra:\n      {a: 1}: [1\n        ]#note\n")); !got.FormUnmodeled || got.ErrorLine != 6 {
		t.Errorf("pnpm flow key open: %+v, want js_lockfile_form_unmodeled at line 6", got)
	}
	// `a&b` and `x*y` are plain scalars, and a block scalar as a list item is text.
	for name, data := range map[string]string{
		"plain &":         head + "    extra: a&b x*y !z\n",
		"list item block": head + "    os:\n      - |-\n        hello\n        \"world #12\n",
	} {
		got := parsePnpm([]byte(data))
		if got.Malformed || got.CommentLines != 0 || len(got.Entries) != 1 {
			t.Errorf("pnpm %s: %+v, want a listed with no comment", name, got)
		}
	}
	if got := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\n  - |-\n    a@1.0.0\n")); !unmodeled(got) {
		t.Errorf(".modules.yaml block skipped: %+v, want unmodeled", got)
	}
	// js-yaml reads an anchor, a tag and a flow collection over two lines, none of which pnpm
	// writes, so each is not modeled.
	for name, modules := range map[string]string{
		"anchor":         "layoutVersion: 5\nnote: &x 1\nskipped:\n  - a@1.0.0\n",
		"tag item":       "layoutVersion: 5\nskipped:\n  - !!str a@1.0.0\n",
		"flow list open": "layoutVersion: 5\nextra:\n  - {a: 1\n    }#note\nskipped:\n  - a@1.0.0\n",
	} {
		if got := parsePnpmModules([]byte(modules)); !unmodeled(got) {
			t.Errorf(".modules.yaml %s: %+v, want unmodeled", name, got)
		}
	}
	listBlock := "layoutVersion: 5\nignoredBuilds:\n  - |-\n    see #12\nskipped:\n  - a@1.0.0\n"
	if got := parsePnpmModules([]byte(listBlock)); got.Malformed || got.CommentLines != 0 ||
		len(got.SkippedKeys) != 1 {
		t.Errorf(".modules.yaml list item block: %+v, want a@1.0.0 skipped and no comment", got)
	}
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for name, extra := range map[string]string{
		"anchor":         "  extra: &x 1\n",
		"list block":     "  extra:\n    - |-\n      text\n",
		"flow open":      "  extra:\n    - {a: 1\n      }#note\n",
		"empty metadata": "\n__metadata:\n",
	} {
		got := parseYarnState([]byte(state + extra))
		switch refused := name == "empty metadata"; {
		case refused && !got.Malformed:
			t.Errorf(".yarn-state.yml %s: %+v, want malformed", name, got)
		case !refused && !unmodeled(got):
			t.Errorf(".yarn-state.yml %s: %+v, want unmodeled", name, got)
		}
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	if got := parseYarn([]byte(berry + "  checksum: &x abc\n")); !unmodeled(got) || got.ErrorLine != 7 {
		t.Errorf("Berry anchor: %+v, want unmodeled at line 7", got)
	}
	for name, extra := range map[string]string{
		"explicit metadata": "\n? __metadata\n:\n  version: 11\n",
		"explicit empty":    "\n? \"__metadata\"\n:\n",
	} {
		got := parseYarn([]byte(berry + extra))
		if !unmodeled(got) && !got.Unsupported || len(got.Entries) != 0 {
			t.Errorf("Berry %s: %+v, want unmodeled or unsupported with no entries", name, got)
		}
		// A replacement __metadata with no version is one Yarn reads no version from.
		if name == "explicit empty" && (!unmodeled(got) || got.ErrorLine != 8) {
			t.Errorf("Berry %s: %+v, want unmodeled at line 8", name, got)
		}
	}
}

// TestGeminiRound26Inputs: .modules.yaml checks a block scalar's header line as any other, a block
// resolution is read only at six spaces with a value on each line, and is unmodeled otherwise, every quoted scalar and flow
// collection closes on its line, a flow resolution item has one separator, and a block scalar's
// header and its blank lines are read as js-yaml reads them.
func TestGeminiRound26Inputs(t *testing.T) {
	// A column-0 item after a block scalar is no list's, as js-yaml reads it, and not modeled.
	if got := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\n  - a@1.0.0\nnote: |\n  hi\n- b@1.0.0\n")); !unmodeled(got) ||
		got.ErrorLine != 6 {
		t.Errorf(".modules.yaml item after a block scalar: %+v, want unmodeled at line 6", got)
	}
	// A `skipped:` with no item, which js-yaml reads as null, is not modeled at its line.
	if got := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\nnote: |\n  hi\n- a@1.0.0\n")); !unmodeled(got) ||
		got.ErrorLine != 2 {
		t.Errorf(".modules.yaml null skipped before a block scalar: %+v, want unmodeled at line 2", got)
	}
	for _, modules := range []string{
		"layoutVersion: 5\nnote: |\n  hi\nnote: 1\nskipped:\n  - a@1.0.0\n",
		"layoutVersion: 5\n\tnote: |\n  hi\nskipped:\n  - a@1.0.0\n",
	} {
		if got := parsePnpmModules([]byte(modules)); !got.Malformed {
			t.Errorf(".modules.yaml %q: %+v, want malformed", modules, got)
		}
	}
	// A key among the skipped items is no item, and not modeled.
	if got := parsePnpmModules([]byte("layoutVersion: 5\nskipped:\n  - a@1.0.0\n  sub: |\n    bar\n")); !unmodeled(got) ||
		got.ErrorLine != 4 {
		t.Errorf(".modules.yaml key among skipped items: %+v, want unmodeled at line 4", got)
	}
	// A flow collection or quoted scalar still open at its line's end, which js-yaml reads on,
	// and a block scalar header with text after it, which js-yaml refuses, are not modeled.
	for _, modules := range []string{
		"layoutVersion: 5\nextra: [\n  1\n  ]#note\nskipped:\n  - a@1.0.0\n",
		"layoutVersion: 5\nextra: 'a\n  b'#note\nskipped:\n  - a@1.0.0\n",
		"layoutVersion: 5\nnote: |#x\nskipped:\n  - a@1.0.0\n",
	} {
		if got := parsePnpmModules([]byte(modules)); !unmodeled(got) {
			t.Errorf(".modules.yaml %q: %+v, want unmodeled", modules, got)
		}
	}
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n"
	for name, entry := range map[string]string{
		"single quote open":        "    resolution: {integrity: " + integrityA + "}\n    extra: 'hello\n      world'#note\n",
		"anchored flow open":       "    resolution: {integrity: " + integrityA + "}\n    extra: &x [\n      1\n      ]#note\n",
		"tagged quote open":        "    resolution: {integrity: " + integrityA + "}\n    extra: !!str \"hello\n      world\"#note\n",
		"quoted value then colon":  "    resolution: {tarball: 'https://evil.example/a.tgz':'x', integrity: " + integrityA + "}\n",
		"double quoted then colon": "    resolution: {tarball: \"https://evil.example/a.tgz\":\"x\", integrity: " + integrityA + "}\n",
		"plain two colons":         "    resolution: {tarball: https://evil.example/a.tgz: x, integrity: " + integrityA + "}\n",
		"a: b: c":                  "    resolution: {integrity: " + integrityA + ", a: b: c}\n",
		"block header in flow":     "    resolution: {integrity: " + integrityA + ", x: |}\n",
		"backtick":                 "    resolution: {integrity: " + integrityA + ", x: `y}\n",
		"bad header":               "    resolution: {integrity: " + integrityA + "}\n    deprecated: |#note\n",
		"zero indicator":           "    resolution: {integrity: " + integrityA + "}\n    deprecated: |0\n      x\n",
		"tab blank in block":       "    resolution: {integrity: " + integrityA + "}\n    deprecated: |\n      hi\n    \t\n      there\n",
	} {
		got := parsePnpm([]byte(head + entry))
		// A quoted scalar or flow collection still open at a line's end is one js-yaml reads on
		// over the next lines.
		if !unmodeled(got) {
			t.Errorf("pnpm %s: %+v, want unmodeled", name, got)
		}
	}
	// js-yaml reads a resolution's fields at the column of the first and a value on the lines
	// after its key, which pnpm never writes, so these are js_lockfile_form_unmodeled.
	for name, entry := range map[string]string{
		"tarball on the next line": "    resolution:\n      integrity: " + integrityA + "\n      tarball:\n        https://evil.example/a.tgz\n",
		"fields at seven":          "    resolution:\n       integrity: " + integrityA + "\n       tarball: https://evil.example/a.tgz\n",
		"fields at five":           "    resolution:\n     integrity: " + integrityA + "\n",
		"nested list":              "    resolution:\n      integrity: " + integrityA + "\n      x:\n        - a\n",
	} {
		if got := parsePnpm([]byte(head + entry)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("pnpm %s: %+v, want unmodeled", name, got)
		}
	}
	explicit := "lockfileVersion: '9.0'\n\npackages:\n\n  ? a@1.0.0\n  : deprecated: |\n      [see #12, \"quoted\n" +
		"    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(explicit)); got.Malformed || len(got.Entries) != 1 {
		t.Errorf("explicit key with a deprecated block: %+v, want a listed", got)
	}
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
		"  extra: [\n    1\n    ]#note\n"
	if got := parseYarnState([]byte(state)); !unmodeled(got) {
		t.Errorf(".yarn-state.yml multi-line flow: %+v, want unmodeled", got)
	}
	if got := parseYarnState([]byte(strings.Replace(state, "  extra: [\n    1\n    ]#note\n",
		"  extra: |#note\n", 1))); !unmodeled(got) {
		t.Errorf(".yarn-state.yml bad block header: %+v, want unmodeled", got)
	}
}

// TestGeminiRound25Inputs: a flow resolution is read only as a list of `key: scalar` items, which
// is all pnpm writes, so an explicit `?` key, a collection key or value, and an anchor, alias or
// tag at any level are js_lockfile_form_unmodeled, in a block resolution as well, as is a `-` item,
// which js-yaml refuses in a flow collection. An alias key ends at white space or a
// flow indicator, so a `:` and a `#` right after it are a separator and a comment.
func TestGeminiRound25Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: "
	for _, resolution := range []string{
		"{integrity: " + integrityA + ", ? tarball: https://evil.example/a.tgz}",
		"{integrity: " + integrityA + ", ?\ttarball: https://evil.example/a.tgz}",
		"{integrity: " + integrityA + ", ? \"tarball\": \"https://evil.example/a.tgz\"}",
		"{integrity: " + integrityA + ", [tarball]: https://evil.example/a.tgz}",
		"{integrity: " + integrityA + ", {tarball: x}: https://evil.example/a.tgz}",
		"{integrity: " + integrityA + ", tarball: [https://evil.example/a.tgz]}",
		"{integrity: " + integrityA + ", x: [&a \"x[\"], tarball: https://evil.example/a.tgz, y: [&b \"]\"]}",
		"{integrity: " + integrityA + ", x: [&a \"],tarball: https://evil.example/a.tgz,y: [x\"]}",
		"{integrity: " + integrityA + ", x: [*a], tarball: https://evil.example/a.tgz}",
		"{integrity: " + integrityA + ", x: {y: !t z}}",
	} {
		if got := parsePnpm([]byte(head + resolution + "\n")); !unmodeled(got) {
			t.Errorf("%s: %+v, want unmodeled", resolution, got)
		}
	}
	dash := "{integrity: " + integrityA + ", - tarball: https://evil.example/a.tgz}"
	if got := parsePnpm([]byte(head + dash + "\n")); !unmodeled(got) {
		t.Errorf("%s: %+v, want unmodeled", dash, got)
	}
	for _, resolution := range []string{
		"{integrity: " + integrityA + ", tarball: \"https://example.com/[a].tgz\"}",
		"{integrity: " + integrityA + ", tarball: https://example.com/?a=1, x: -1}",
		"{\"integrity\":" + integrityA + ", tarball: https://example.com/a.tgz}",
	} {
		got := parsePnpm([]byte(head + resolution + "\n"))
		if got.Malformed || len(got.Entries) != 1 || got.Entries[0].Host != "example.com" {
			t.Errorf("%s: %+v, want host example.com", resolution, got)
		}
	}
	for _, line := range []string{"tarball: [https://evil.example/]", "tarball: {a: b}"} {
		data := head + "\n      integrity: " + integrityA + "\n      " + line + "\n"
		if got := parsePnpm([]byte(data)); !unmodeled(got) {
			t.Errorf("block %q: %+v, want unmodeled", line, got)
		}
	}
	// js-yaml reads a block `[tarball]:` key as `tarball`, and pnpm writes no flow-collection key,
	// so one is js_lockfile_form_unmodeled.
	for _, line := range []string{"[tarball]: https://evil.example/a.tgz", "{tarball: x}: y"} {
		data := head + "\n      integrity: " + integrityA + "\n      " + line + "\n"
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.Malformed || len(got.Entries) != 0 {
			t.Errorf("block %q: %+v, want js_lockfile_form_unmodeled", line, got)
		}
	}
	// An explicit key in a resolution is not a form the scan reads, so the file is not modeled.
	for _, line := range []string{"? tarball: https://evil.example/a.tgz", "?\ttarball: x", "?"} {
		data := head + "\n      integrity: " + integrityA + "\n      " + line + "\n"
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.Malformed {
			t.Errorf("block %q: %+v, want unmodeled", line, got)
		}
	}
	for _, flow := range []string{"{*x :#note", "{*x :\"v\"#note", "{*x: v #note"} {
		state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
			"  a: &x \"k\"\n  b: " + flow + "\n  }\n"
		if got := parseYarnState([]byte(state)); !unmodeled(got) {
			t.Errorf(".yarn-state.yml %q: %+v, want unmodeled", flow, got)
		}
		modules := "layoutVersion: 5\na: &x \"k\"\nb: " + flow + "\n  }\nskipped:\n  - a@1.0.0\n"
		if got := parsePnpmModules([]byte(modules)); !unmodeled(got) {
			t.Errorf(".modules.yaml %q: %+v, want unmodeled", flow, got)
		}
	}
	for raw, want := range map[string]bool{"{*x :\"v}\"}": true, "{*x : v}": true, "[*x, *y]": true,
		"{* : v}": false} {
		if got := yamlFlowCloses(raw); got != want {
			t.Errorf("yamlFlowCloses(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestABlockScalarsContentIsNotYAML: js-yaml writes a multi-line string, such as a deprecation
// message, as a literal or folded block scalar, whose content lines are text: no bracket, quote,
// `#`, marker or property in them is YAML syntax. pnpm writes one only for `deprecated`, and a
// block scalar elsewhere, where a value this table reads would be the header, is refused, as it
// is in .yarn-state.yml, which Yarn writes with JSON strings, so a content line can't pose as a
// location.
func TestABlockScalarsContentIsNotYAML(t *testing.T) {
	content := "      [see #12, \"quoted\n      --- &x *y !z {\n\n      ... end\n"
	for _, header := range []string{"|", "|-", ">", ">+", "|2-", "|-2", "| # header comment"} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n    deprecated: " + header + "\n" + content + "\n  b@1.0.0:\n" +
			"    resolution: {integrity: " + integrityB + "}\n"
		comments := 0
		if strings.Contains(header, "#") {
			comments = 1
		}
		got := parsePnpm([]byte(data))
		if got.Malformed || got.CommentLines != comments || len(got.Entries) != 2 {
			t.Errorf("pnpm deprecated %q: %+v, want a and b and %d comment lines", header, got, comments)
		}
	}
	tarball := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution:\n" +
		"      integrity: " + integrityA + "\n      tarball: |-\n        https://example.com/a.tgz\n"
	if got := parsePnpm([]byte(tarball)); !unmodeled(got) {
		t.Errorf("a block scalar as a tarball: %+v, want unmodeled", got)
	}
	hash := "lockfileVersion: '9.0'\n\npatchedDependencies:\n  a@1.0.0:\n    hash: |\n" +
		"    path: patches/a.patch\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	if got := parsePnpm([]byte(hash)); !unmodeled(got) {
		t.Errorf("a block scalar as a patch hash: %+v, want unmodeled", got)
	}
	modules := "layoutVersion: 5\nnote: |\n  [unclosed # text\n  - b@1.0.0\nskipped:\n  - a@1.0.0\n"
	got := parsePnpmModules([]byte(modules))
	if _, skipped := got.SkippedKeys["a@1.0.0"]; got.Malformed || got.CommentLines != 0 || !skipped ||
		len(got.SkippedKeys) != 1 {
		t.Errorf(".modules.yaml with a block scalar: %+v, want only a@1.0.0 skipped", got)
	}
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  extra: |\n    - \"node_modules/b\"\n" +
		"  locations:\n    - \"node_modules/a\"\n"
	if got := parseYarnState([]byte(state)); !unmodeled(got) {
		t.Errorf(".yarn-state.yml with a block scalar: %+v, want unmodeled", got)
	}
	// js-yaml 3.14.1 reads a block scalar (readBlockScalar), which Berry never writes, so a Berry
	// yarn.lock with one is not modeled, on its key's line or on a line of its own below it, while
	// a header js-yaml refuses, such as `|0`, is malformed.
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, tail := range []string{"  description: |\n    [see #12\n", "  extra: >-\n    hello\n",
		"  extra: | # note\n    hello\n", "  extra:\n    |\n      hello\n"} {
		if got := parseYarn([]byte(berry + tail)); !unmodeled(got) || got.ErrorLine != 7 && got.ErrorLine != 8 {
			t.Errorf("Berry with a block scalar %q: %+v, want unmodeled", tail, got)
		}
	}
	for _, data := range []string{"__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: |-\n    1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
		"__metadata:\n  version: |\n    8\n"} {
		if got := parseYarn([]byte(data)); !unmodeled(got) {
			t.Errorf("Berry with a block scalar field %q: %+v, want unmodeled", data, got)
		}
	}
	if got := parseYarn([]byte(berry + "  extra: |0\n    hello\n")); !got.FormUnmodeled {
		t.Errorf("Berry with a refused block scalar header: %+v, want unmodeled", got)
	}
}

// TestGeminiRound24Inputs: a flow resolution splits at any unquoted `,` and a quoted key's `:`
// with no space, a verbatim tag ends at its `>`, a patch locator Yarn's RANGE_REGEX or parseSpec
// refuses names no version, Yarn 4's `~/` is an empty project path, and a leading `---#` in
// Berry is not modeled.
func TestGeminiRound24Inputs(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: "
	for name, test := range map[string]struct {
		resolution string
		host       string
	}{
		"a comma with no space":        {"{integrity: " + integrityA + ",tarball: https://evil.example/a.tgz}", "evil.example"},
		"a quoted key's colon":         {"{integrity: " + integrityA + ", \"tarball\":\"https://evil.example/a.tgz\"}", "evil.example"},
		"an anchor after a bare comma": {"{x: 1,&a#b tarball: https://evil.example/a.tgz}", "unmodeled"},
		"an anchor after a quoted key": {"{integrity: " + integrityA + ", \"tarball\":&t https://evil.example/a.tgz}", "unmodeled"},
		"a repeated key with no value": {"{tarball: https://evil.example/a.tgz, tarball}", ""},
	} {
		got := parsePnpm([]byte(head + test.resolution + "\n"))
		switch {
		case test.host == "unmodeled":
			if !unmodeled(got) {
				t.Errorf("%s: %+v, want unmodeled", name, got)
			}
		case test.host == "" && !got.Malformed:
			t.Errorf("%s: %+v, want malformed", name, got)
		case test.host != "" && (got.Malformed || len(got.Entries) != 1 || got.Entries[0].Host != test.host):
			t.Errorf("%s: %+v, want host %s", name, got, test.host)
		}
	}
	verbatim := "extra: !<tag:yaml.org,2002:str>#comment\n"
	for name, test := range map[string]struct {
		parse func([]byte) parseResult
		data  string
	}{
		"pnpm": {parsePnpm, "lockfileVersion: '9.0'\n" + verbatim + "packages:\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n"},
		".modules.yaml": {parsePnpmModules, "layoutVersion: 5\n" + verbatim + "skipped:\n  - a@1.0.0\n"},
		".yarn-state.yml": {parseYarnState, "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n" +
			"    - \"node_modules/a\"\n  " + verbatim},
	} {
		if got := test.parse([]byte(test.data)); !unmodeled(got) {
			t.Errorf("%s with a verbatim tag and a comment: %+v, want unmodeled", name, got)
		}
	}
	for _, reference := range []string{"patch:a@npm%3A1.0.0", "patch:a@npm%3A1.0.0::x=1#./a.patch",
		"patch:a@npm%3A1.0.0#./a.patch\n"} {
		if got := patchedVersion(reference); got != "" {
			t.Errorf("patchedVersion(%q) = %q, want none", reference, got)
		}
	}
	for _, locator := range []string{"a@patch:a@npm%3A1.0.0#optional!~/&~/ok.patch::version=1.0.0&hash=abc",
		"a@patch:a@npm%3A1.0.0#~/::version=1.0.0&hash=abc"} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		if entries := parseYarn([]byte(data)).Entries; len(entries) != 1 || entries[0].Patched != "" {
			t.Errorf("%s: %+v, want patched NULL", locator, entries)
		}
	}
	berry := "---#comment:\n__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n"
	// js-yaml 3.14.1 and 4.1.0 read a leading `---` as the document's start and skip a comment
	// right after it (readDocument and skipSeparationSpace), which Berry never writes.
	if got := parseYarn([]byte(berry)); !unmodeled(got) || got.ErrorLine != 1 {
		t.Errorf("Berry with a leading ---#comment: %+v, want unmodeled at line 1", got)
	}
}

// TestBerryLeadingDirectivesAreUnmodeled: js-yaml 3.14.1 and 4.1.0 read `%` directive lines and a
// `---` start marker before a document's content (readDocument), which Berry's stringifySyml never
// writes, so a Berry yarn.lock that starts with either is not modeled, never malformed.
func TestBerryLeadingDirectivesAreUnmodeled(t *testing.T) {
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"a %YAML directive":                 {"%YAML 1.2\n---\n" + berry, 1},
		"a %YAML directive after a comment": {"# note\n%YAML 1.1\n---\n" + berry, 2},
		"a %TAG directive":                  {"%TAG ! tag:example.com,2000:\n---\n" + berry, 1},
		"a start marker":                    {"---\n" + berry, 1},
		"a start marker and a comment":      {"--- # note\n" + berry, 1},
		// loadDocuments and skipSeparationSpace count only the spaces at a line's start as its
		// indentation, so a tab before `%` or `---` leaves it at column 0.
		"a tab-led directive":                    {"\t%YAML 1.2\n---\n" + berry, 1},
		"a tab-led directive after a comment":    {"# note\n\t %YAML 1.2\n---\n" + berry, 2},
		"a tab-led start marker":                 {"\t---\n" + berry, 1},
		"a tab-led start marker after a comment": {"# note\n\t---\n" + berry, 2},
		"a tab and space before a start marker":  {"\t ---\n" + berry, 1},
		"a tab-led start marker and a comment":   {"\t---#note\n" + berry, 1},
	} {
		if got := parseYarn([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	if got := parseYarn([]byte(berry)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("no directive: %+v, want a@1.0.0 listed", got)
	}
	// A `%` after a leading space on any line, the first line's included (loadDocuments counts
	// those spaces), and a tab-led `%` after the content, are content js-yaml refuses.
	for name, data := range map[string]string{
		"a space-led % on line 1":       " %YAML 1.2\n---\n" + berry,
		"a space-led % on line 2":       "# note\n %YAML 1.2\n---\n" + berry,
		"a tab-led % after the content": berry + "\t%YAML 1.2\n",
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
}

// TestBerryTrailingDocumentEndIsUnmodeled: js-yaml 3.14.1 and 4.1.0 end the document at a
// column-0 `...` after its content, alone or before white space and a comment (readDocument), and
// refuse any content after it as a second document, so a Berry yarn.lock ending with one is not
// modeled, and `... foo` or a later entry is malformed.
func TestBerryTrailingDocumentEndIsUnmodeled(t *testing.T) {
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for name, test := range map[string]struct {
		data      string
		line      int
		malformed bool
	}{
		"a document end":                   {berry + "...\n", 7, false},
		"a document end and a comment":     {berry + "... # end\n", 7, false},
		"a document end and blank lines":   {berry + "...  \n\n# end\n", 7, false},
		"text after the marker":            {berry + "... foo\n", 7, true},
		"an entry after the marker":        {berry + "...\n\"b@npm:^1\":\n  version: 1.0.0\n", 8, true},
		"a second marker after the marker": {berry + "...\n...\n", 8, true},
	} {
		got := parseYarn([]byte(test.data))
		if got.Malformed != test.malformed || got.FormUnmodeled == test.malformed || got.ErrorLine != test.line ||
			len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed %v at line %d", name, got, test.malformed, test.line)
		}
	}
}

// TestBerryNextLineValuesAreUnmodeled: js-yaml 3.14.1 and 4.1.0 read a mapping value on the lines
// below its key (readBlockMapping), which Berry's stringifySyml never writes. A field the scan
// reads, the metadata's version or another metadata value, and a dependency's range, with the
// value there are not modeled, never malformed, and an entry with no version on its line is never
// left out with no count.
func TestBerryNextLineValuesAreUnmodeled(t *testing.T) {
	meta := "__metadata:\n  version: 8\n\n"
	npm := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	tarball := "\"foo@https://example.com/foo-1.0.0.tgz\":\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"a tarball's version":       {meta + npm + tarball + "  version:\n    1.0.0\n  resolution: \"foo@https://example.com/foo-1.0.0.tgz\"\n", 8},
		"a tarball's null version":  {meta + npm + tarball + "  version:\n  resolution: \"foo@https://example.com/foo-1.0.0.tgz\"\n", 8},
		"a resolution":              {meta + "\"a@npm:^1\":\n  version: 1.0.0\n  resolution:\n    \"a@npm:1.0.0\"\n", 6},
		"a checksum":                {meta + npm + "  checksum:\n    10c0/abc\n", 7},
		"the metadata's version":    {"__metadata:\n  version:\n    8\n\n" + npm, 2},
		"another metadata value":    {"__metadata:\n  version: 8\n  cacheKey:\n    10c0\n\n" + npm, 4},
		"a dependency's range":      {meta + npm + "  dependencies:\n    foo:\n      \"npm:1.0.0\"\n", 8},
		"a dependency as a mapping": {meta + npm + "  dependencies:\n    b:\n      c: x\n", 8},
	} {
		got := parseYarn([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line %d", name, got, test.line)
		}
	}
	if got := parseYarn([]byte(meta + npm + tarball + "  version: 1.0.0\n  resolution: \"foo@https://example.com/foo-1.0.0.tgz\"\n")); got.Malformed ||
		got.FormUnmodeled || len(got.Entries) != 2 {
		t.Errorf("values on their lines: %+v, want a and foo listed", got)
	}
}

// TestSolRound24Inputs: js-yaml keeps a node's start after a tag property, as after an anchor, so
// a quoted scalar after `!!str`, `!<tag:yaml.org,2002:str>` or a named handle closes and a `#`
// right after it is a comment.
func TestSolRound24Inputs(t *testing.T) {
	for _, tag := range []string{"!!str", "!<tag:yaml.org,2002:str>", "!e!str"} {
		state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  extra: " + tag + " \"x\"#note\n" +
			"  locations:\n    - \"node_modules/a\"\n"
		if got := parseYarnState([]byte(state)); !unmodeled(got) {
			t.Errorf(".yarn-state.yml %s: %+v, want unmodeled", tag, got)
		}
		pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n    deprecated: " + tag + " \"x\"#note\n"
		if got := parsePnpm([]byte(pnpm)); !unmodeled(got) {
			t.Errorf("pnpm %s: %+v, want unmodeled", tag, got)
		}
	}
	// A tag's name runs to white space, `#` included, so `!!str#x` has no comment.
	if cut, found := cutTrailingComment("  extra: !!str#x \"y\""); found {
		t.Errorf("a # in a tag's name: cut to %q, want kept", cut)
	}
}

// TestGeminiRound23Inputs: js-yaml skips separation, a comment included, right after a flow
// collection's `[`, `{`, `,` and value `:`, and takes `---` or `...` at column 0 before a space or
// a tab as a document separator, so content after one on its line is refused.
func TestGeminiRound23Inputs(t *testing.T) {
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
		"  extra: {x: 1,#comment\n    y: 2}\n"
	if got := parseYarnState([]byte(state)); !unmodeled(got) {
		t.Errorf(".yarn-state.yml with {x: 1,#comment: %+v, want unmodeled", got)
	}
	modules := "layoutVersion: 5\nhoistedDependencies: {#comment\n  x: 1}\nskipped:\n  - a@1.0.0\n"
	if got := parsePnpmModules([]byte(modules)); !unmodeled(got) {
		t.Errorf(".modules.yaml with {#comment: %+v, want unmodeled", got)
	}
	for line, want := range map[string]bool{"{a:#foo}": false, "[-#foo]": false, "[&x#foo]": false,
		"{a: \"#foo\"}": false, "{#comment": true, "{x: 1,#comment": true, "{\"k\":#c": true,
		"[#c": true} {
		if _, found := cutTrailingComment("  extra: " + line); found != want {
			t.Errorf("cutTrailingComment(%q) found = %v, want %v", line, found, want)
		}
	}
	lock := "lockfileVersion: '9.0'\npatchedDependencies:\n  a@1.0.0:\n    hash: abc\n" +
		"    path: patches/a.patch\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\nsnapshots:\n  a@1.0.0(patch_hash=abc): {}\n"
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for name, test := range map[string]struct {
		parse func([]byte) parseResult
		data  string
	}{
		"pnpm, --- foo: bar":          {parsePnpm, "---\n" + lock + "--- foo: bar\n"},
		"pnpm, ... foo: bar":          {parsePnpm, lock + "... foo: bar\n"},
		"pnpm, ---<tab>foo: bar":      {parsePnpm, lock + "---\tfoo: bar\n"},
		"pnpm, ---#note: 1 after ...": {parsePnpm, "---\nlockfileVersion: '9.0'\n...\n---#note: 1\n---\n" + lock},
		"berry, --- foo:":             {parseYarn, berry + "--- foo:\n  version: 1.0.0\n"},
		".yarn-state.yml, ... foo:":   {parseYarnState, "__metadata:\n  version: 1\n... foo: 1\n"},
		".modules.yaml, --- foo: 1":   {parsePnpmModules, "layoutVersion: 5\n--- foo: 1\n"},
	} {
		// pnpm-lock.yaml, .yarn-state.yml and .modules.yaml read a refusal outside the few they
		// model as not modeled.
		got := test.parse([]byte(test.data))
		if strings.HasPrefix(name, "pnpm") || strings.HasPrefix(name, ".yarn-state.yml") ||
			strings.HasPrefix(name, ".modules.yaml") {
			if !unmodeled(got) {
				t.Errorf("%s: %+v, want unmodeled", name, got)
			}
		} else if !got.Malformed {
			t.Errorf("%s: %+v, want malformed", name, got)
		}
	}
}

// TestAFlowResolutionWithAPropertyIsUnmodeled: js-yaml strips an anchor, alias or tag before a flow
// mapping's key or value, and ends an anchor's name only at white space or a flow indicator
// (readAnchorProperty at 4.1.0), so `&note#secret` is a name and no comment. pnpm writes none, and
// the line scanner would read `&a#b tarball` as one key and hide the field, so the file is not
// modeled.
func TestAFlowResolutionWithAPropertyIsUnmodeled(t *testing.T) {
	for name, resolution := range map[string]string{
		"an anchor before the first key": "{&note#secret integrity: " + integrityA +
			", tarball: https://example.com/a.tgz}",
		"an anchor before tarball": "{integrity: " + integrityA + ", &a#b tarball: https://example.com/a.tgz}",
		"an anchor before a value": "{integrity: " + integrityA + ", tarball: &t https://example.com/a.tgz}",
		"an alias as a value":      "{integrity: " + integrityA + ", tarball: *t}",
		"a tag before a key":       "{integrity: " + integrityA + ", !!str tarball: https://example.com/a.tgz}",
		// A block resolution is read the same way.
		"a block value's anchor": "\n      integrity: " + integrityA + "\n      tarball: &source https://example.com/a.tgz",
		"a block key's anchor":   "\n      integrity: " + integrityA + "\n      &k tarball: https://example.com/a.tgz",
		"a block value's alias":  "\n      integrity: " + integrityA + "\n      tarball: *source",
		"a block value's tag":    "\n      integrity: " + integrityA + "\n      tarball: !!str https://example.com/a.tgz",
	} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: " + resolution + "\n"
		if got := parsePnpm([]byte(data)); !unmodeled(got) {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
}

// TestGeminiRound22Inputs: a `:` inside a flow plain scalar opens no scalar, a `]` outside a flow
// collection closes none, a Classic comment after content or a tab is unmodeled, and `---#` is a
// marker only at the file's start.
func TestGeminiRound22Inputs(t *testing.T) {
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n"
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  %s\n  locations:\n" +
		"    - \"node_modules/a\"\n%s"
	pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\n"
	classic := "# yarn lockfile v1\n\n%s\n  version %s\n" +
		"  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n%s"
	for name, test := range map[string]struct {
		parse     func([]byte) parseResult
		data      string
		comments  int
		malformed bool
		undecided bool
	}{
		"berry, b:'c in a flow mapping": {parseYarn, berry + "  extra: {a: b:'c, d: 'e #1'}\n",
			0, false, false},
		".yarn-state.yml, b:'c and a comment": {parseYarnState,
			fmt.Sprintf(state, "extra: {a: b:'c} # don't", ""), 1, false, false},
		"berry, foo]#bar key": {parseYarn, berry + "  foo]#bar: 1\n", 0, false, false},
		"pnpm, issue[1]#2":    {parsePnpm, pnpm + "    deprecated: see issue[1]#2\n", 0, false, false},
		".yarn-state.yml, foo]#bar": {parseYarnState,
			fmt.Sprintf(state, "extra: 1", "    - node_modules/foo]#bar\n"), 0, false, false},
		"pnpm, a ---#foo key": {parsePnpm, "lockfileVersion: '9.0'\n---#foo: bar\n" +
			pnpm[len("lockfileVersion: '9.0'\n"):], 0, false, false},
		"pnpm, ---#note between documents": {parsePnpm, "---\nlockfileVersion: '9.0'\n---#note\n" +
			pnpm, 0, true, false},
	} {
		got := test.parse([]byte(test.data))
		// pnpm-lock.yaml reads a refusal outside the few it models as not modeled.
		if strings.HasPrefix(name, "pnpm") && test.malformed {
			if !unmodeled(got) {
				t.Errorf("%s: %+v, want unmodeled", name, got)
			}
			continue
		}
		if got.Malformed != test.malformed || got.Undecided != test.undecided {
			t.Errorf("%s: malformed %v, undecided %v, want %v, %v", name, got.Malformed,
				got.Undecided, test.malformed, test.undecided)
			continue
		}
		if !test.malformed && !test.undecided && (got.CommentLines != test.comments ||
			len(got.Entries) != 1) {
			t.Errorf("%s: %+v, want one entry and %d comment lines", name, got, test.comments)
		}
	}
	// Yarn 1's writer writes no comment after content and no tab, so a Classic line with either is
	// unmodeled.
	for name, data := range map[string]string{
		"a tab-indented header and a comment": fmt.Sprintf(classic, "\ta@^1.0.0: # note", "\"1.0.0\"", ""),
		"a tab in a comment after a number": fmt.Sprintf(classic, "a@^1.0.0:", "\"1.0.0\"",
			"  ignored 1#\tnote\n"),
		"a bad line with a tab in its comment": fmt.Sprintf(classic, "a@^1.0.0:", "1.0.0 # a\tb", ""),
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("classic, %s: %+v, want unmodeled", name, got)
		}
	}
}

// TestADocumentEndIsReadAsJsYamlReadsIt: js-yaml ends a document at a `...` line, alone or before
// white space and a comment, and refuses anything after it but another document's `---`, which
// pnpm 11 splits on before js-yaml reads either. `...#note` is no marker but a scalar where a
// mapping entry is due, which js-yaml refuses, so each reader refuses it.
func TestADocumentEndIsReadAsJsYamlReadsIt(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\n"
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n"
	state := "__metadata:\n  version: 1\n  nmMode: classic\n\n\"a@npm:1.0.0\":\n" +
		"  locations:\n    - \"node_modules/a\"\n"
	modules := "layoutVersion: 5\nskipped:\n  - a@1.0.0\n"
	for name, test := range map[string]struct {
		parse     func([]byte) parseResult
		data      string
		malformed bool
	}{
		"pnpm, ...":                 {parsePnpm, pnpm + "...\n", false},
		"pnpm, ... and a comment":   {parsePnpm, pnpm + "... #note\n", false},
		"pnpm, ...#note":            {parsePnpm, pnpm + "...#note\n", true},
		"pnpm, a key after ...":     {parsePnpm, pnpm + "...\nextra: 1\n", true},
		"pnpm, a key-less top line": {parsePnpm, pnpm + "stray\n", true},
		"berry, ...#note":           {parseYarn, berry + "...#note\n", false},
		".yarn-state.yml, ...#note": {parseYarnState, state + "...#note\n", true},
		".modules.yaml, ...#note":   {parsePnpmModules, modules + "...#note\n", true},
		"pnpm 11, ... before the lockfile": {parsePnpm, "---\nlockfileVersion: '9.0'\n" +
			"importers:\n\n  .:\n    configDependencies: {}\n...\n---\n" + pnpm, false},
	} {
		got := test.parse([]byte(test.data))
		// pnpm-lock.yaml, .yarn-state.yml and .modules.yaml read a refusal outside the few they
		// model as not modeled.
		if test.malformed && (strings.HasPrefix(name, "pnpm") || strings.HasPrefix(name, ".yarn-state.yml") ||
			strings.HasPrefix(name, ".modules.yaml")) {
			if !unmodeled(got) {
				t.Errorf("%s: %+v, want unmodeled", name, got)
			}
			continue
		}
		if got.Malformed != test.malformed {
			t.Errorf("%s: malformed = %v, want %v", name, got.Malformed, test.malformed)
		}
	}
}

// TestATrailingCommentIsCutAndFlagged: pnpm and Yarn write no comment after a line's content, so
// one, a `#` after a space or a tab or right after a closing quote, is cut off rather than read
// exactly, the file's packages are still listed, and each such line is counted. A whole-line
// comment and a `#` inside a quoted scalar are neither.
func TestATrailingCommentIsCutAndFlagged(t *testing.T) {
	resolved := "  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#" +
		"1111111111111111111111111111111111111111\"\n"
	for name, test := range map[string]struct {
		parse    func([]byte) parseResult
		data     string
		comments int
	}{
		"pnpm": {parsePnpm, "lockfileVersion: '9.0' # v9\n\npackages:\n  # whole line\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "} # npm\n", 2},
		"pnpm, # in a quote": {parsePnpm, "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n    deprecated: 'see #1'\n", 0},
		"berry": {parseYarn, "__metadata: # m\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\t# v\n" +
			"  resolution: \"a@npm:1.0.0\"\n", 2},
		// A comment the cut misses but a check reads past is counted too.
		"pnpm, # after a flow closer": {parsePnpm, "lockfileVersion: '9.0'\n\nsettings: {}# note\n\n" +
			"packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 1},
		"pnpm snapshot, # after {}": {parsePnpm, "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n\nsnapshots:\n\n  a@1.0.0: {}#note\n", 1},
		"berry, # after a nested flow": {parseYarn, "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n" +
			"  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  dependenciesMeta: {foo: {optional: true}}#note\n", 1},
		"pnpm, a quote inside a plain scalar": {parsePnpm, "lockfileVersion: '9.0'\n\n" + "packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
			"    deprecated: see \"x # comment\"\n", 1},
		"pnpm, ---# at the start": {parsePnpm, "---#comment\nlockfileVersion: '9.0'\n\n" + "packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 1},
		"pnpm, # in a quoted flow value": {parsePnpm, "lockfileVersion: '9.0'\n\n" + "packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
			"    extra: {\"k\" :'v #1'}\n", 0},
		"berry, # in a quoted flow value": {parseYarn, "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n" +
			"  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  extra: {\"k\" :'v #1'}\n", 0},
		".yarn-state.yml, # after a flow closer": {parseYarnState, "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n" +
			"  extra: {}#comment\n  locations:\n    - \"node_modules/a\"\n", 1},
		".yarn-state.yml": {parseYarnState, "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n" +
			"  locations:\n    - \"node_modules/a\" # installed\n    - \"packages/b #1/node_modules/a\"\n", 1},
	} {
		got := test.parse([]byte(test.data))
		if got.Malformed || got.CommentLines != test.comments || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want one entry and %d comment lines", name, got, test.comments)
		}
	}
	// Yarn 1's writer writes no comment after content, so a Classic line with one is unmodeled,
	// and one with a `#` in a string written as stringify.js writes it is read.
	for name, data := range map[string]string{
		"classic": "# yarn lockfile v1\n\na@^1.0.0: # header\n  version \"1.0.0\"#v\n" +
			resolved,
		"classic, # after a colon": "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" +
			resolved + "  ignored:# note\n",
		"classic, # after a number": "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" +
			resolved + "  ignored 1#note\n",
		"classic, # after true": "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" +
			resolved + "  optional true#note\n",
		"classic, a tab in a comment after true": "# yarn lockfile v1\n\na@^1.0.0:\n" +
			"  version \"1.0.0\"\n" + resolved + "  optional true# note\t\n",
		"classic header, # after the colon": "# yarn lockfile v1\n\na@^1.0.0:#note\n" +
			"  version \"1.0.0\"\n" + resolved,
		"classic, # after dependencies' colon": "# yarn lockfile v1\n\na@^1.0.0:\n" +
			"  version \"1.0.0\"\n" + resolved + "  dependencies:#comment\n    b \"^1\"\n",
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
	quoted := "# yarn lockfile v1\n\na@^1.0.0:\n  version \"1.0.0\"\n" + resolved + "  extra \"v #1\"\n"
	if got := parseYarn([]byte(quoted)); got.FormUnmodeled || got.CommentLines != 0 || len(got.Entries) != 1 {
		t.Errorf("classic, # in a quoted string: %+v, want a and no comment", got)
	}
	// A `]` inside a plain scalar closes no flow collection, so a `#` after it is text.
	if cut, found := cutTrailingComment("  - foo@file:../pkg]#test.tgz"); found {
		t.Errorf("a # after a plain scalar's ]: cut to %q, want kept", cut)
	}
	// In a flow collection a `:` starts a value only before white space or a flow indicator, or
	// after a quoted or collection key, so `a:'v` is one plain scalar and its `#` is a comment.
	for line, want := range map[string]bool{
		"  extra: {a:'v # comment'}":   true,
		"  extra: {\"k\" :'v #1'}":     false,
		"  extra: {\"k\":'v #1'}":      false,
		"  extra: {[a]:'v #1'}":        false,
		"  extra: {a: 'v #1'}":         false,
		"  extra: {a:[b], c:'d # e'}":  true,
		"  extra: {a:[b], c: 'd # e'}": false,
	} {
		if _, found := cutTrailingComment(line); found != want {
			t.Errorf("cutTrailingComment(%q) found = %v, want %v", line, found, want)
		}
	}
	state := parseYarnState([]byte("__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n" +
		"  extra: {a:'v # comment'}\n  locations:\n    - \"node_modules/a\"\n"))
	if !unmodeled(state) {
		t.Errorf(".yarn-state.yml with a comment after a:'v: %+v, want unmodeled", state)
	}
	for data, comments := range map[string]int{
		"layoutVersion: 5\nskipped:\n  - a@1.0.0 # optional\n":                       1,
		"layoutVersion: 5\nhoistedDependencies: {}#comment\nskipped:\n  - a@1.0.0\n": 1,
	} {
		modules := parsePnpmModules([]byte(data))
		if _, skipped := modules.SkippedKeys["a@1.0.0"]; modules.Malformed || modules.CommentLines != comments || !skipped {
			t.Errorf(".modules.yaml %q: %+v, want a@1.0.0 skipped and %d comment lines", data, modules, comments)
		}
	}
}

// TestOversizedBunPatchKeysAreCharged: every patchedDependencies key is charged to the name
// budget before its length is checked, so oversized keys past the cap still mark the read partial.
func TestOversizedBunPatchKeysAreCharged(t *testing.T) {
	long := strings.Repeat("a", maxNameLen+maxVersionLen+2)
	budget := recordBudget{names: maxRecordsPerFile - 1}
	patches, partial := bunPatches([]byte(`{"`+long+`1": "p1", "`+long+`2": "p2"}`), &budget)
	if !partial || len(patches) != 0 {
		t.Errorf("patches %v, partial %v, want none kept and partial", patches, partial)
	}
}

// TestARepeatedNpmRootIsNotModeled: npm writes `packages[""]` once, so a repeated project entry is
// not modeled at the repeat, after one that declares more names than the cap too.
func TestARepeatedNpmRootIsNotModeled(t *testing.T) {
	var many strings.Builder
	for index := range maxRecordsPerFile + 1 {
		if index > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"n` + strconv.Itoa(index) + `": "1"`)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {` + many.String() + `}},` + "\n" +
		`"": {"dependencies": {"lodash": "^4"}}, "node_modules/lodash": {"version": "4.17.21"}}}`
	if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 2 {
		t.Errorf("%+v, want not modeled at line 2", result)
	}
}

// TestARepeatedYarnPatchVersionIsNone: Yarn's patchUtils reads a `version` binding only when
// querystring gives one string, so a repeated one, which it gives as an array, is no version, and
// a `file:` patch with one has none.
func TestARepeatedYarnPatchVersionIsNone(t *testing.T) {
	base := "patch:a@file%3A../a.tgz#./a.patch::"
	for params, want := range map[string]string{"version=1.0.0&hash=abc": "1.0.0",
		"version=1.0.0&version=2.0.0&hash=abc": "", "version=1.0.0&version=1.0.0": ""} {
		if got := patchedVersion(base + params); got != want {
			t.Errorf("%s: %q, want %q", params, got, want)
		}
	}
	// parseRange decodes the whole source before parseLocator splits it, so an encoded `@` names
	// the locator too, and a reference of `unknown` is refused.
	for reference, want := range map[string]string{
		"patch:a%40npm%3A1.0.0#./a.patch":                      "1.0.0",
		"patch:%40s%2Fa%40npm%3A1.0.0#./a.patch":               "1.0.0",
		"patch:a%40file%3A..%2Fa.tgz#./a.patch::version=1.0.0": "1.0.0",
		"patch:a#./a.patch::version=1.0.0":                     "",
		"patch:a@unknown#./a.patch::version=1.0.0":             "",
		"patch:a@npm%3A1.0.0#./a.patch":                        "1.0.0",
	} {
		if got := patchedVersion(reference); got != want {
			t.Errorf("%s: %q, want %q", reference, got, want)
		}
	}
	// querystring.parse reads the first 1,000 fields, empty ones included, so a binding after
	// them is not seen.
	filler := strings.Repeat("&", 1000)
	for params, want := range map[string]string{"version=1.0.0" + filler + "version=2.0.0": "1.0.0",
		filler + "version=2.0.0": "", "x" + filler + "version=2.0.0": "",
		strings.Repeat("&", 999) + "version=2.0.0":     "2.0.0",
		strings.Repeat("k=1&", 1000) + "version=1.0.0": ""} {
		if got := patchedVersion(base + params); got != want {
			t.Errorf("%d fields: %q, want %q", strings.Count(params, "&")+1, got, want)
		}
	}
}

// withWindowsPaths sets whether patch paths are read as the scan's platform reads them on Windows
// for one test.
func withWindowsPaths(t *testing.T, windows bool) {
	t.Helper()
	saved := windowsPaths
	t.Cleanup(func() { windowsPaths = saved })
	windowsPaths = windows
}

// TestGeminiRound28Inputs: pnpm keeps a `#` in a link: or file: path as written, a later
// `__metadata` in .yarn-state.yml replaces the first however its key is written, every Berry line's
// flow collections close on it, a Classic file whose lexer fails is read as a whole, pnpm 5 and 6
// test `optional` for truth, a block header is never alone on its line, and a drive's root names a
// directory on Windows.
func TestGeminiRound28Inputs(t *testing.T) {
	packages := "\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, data := range map[string]string{
		"link importer": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      local:\n" +
			"        specifier: link:../lib#one\n        version: link:../lib#one\n" + packages,
		"file importer": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      c-lib:\n" +
			"        specifier: workspace:*\n        version: link:packages/c#-lib\n" + packages,
		"v5 top-level file": "lockfileVersion: 5.4\n\ndependencies:\n  local: file:../x#y\n" +
			"\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
	} {
		if got := parsePnpm([]byte(data)); got.Malformed || len(got.Entries) != 1 {
			t.Errorf("pnpm %s: %+v, want a listed", name, got)
		}
	}
	entry := "\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for name, test := range map[string]struct {
		data                         string
		unsupported, rows, unmodeled bool
	}{
		"later plain":    {data: "__metadata:\n  version: 1\n\n" + entry + "\n__metadata:\n  version: 2\n", unsupported: true},
		"later restores": {data: "__metadata:\n  version: 2\n\n" + entry + "\n__metadata:\n  version: 1\n", rows: true},
		"later quoted": {data: "__metadata:\n  version: 1\n\n" + entry +
			"\n\"__metadata\":\n  locations:\n    - \"node_modules/x\"\n  version: 2\n", unsupported: true},
		"later padded": {data: "__metadata:\n  version: 1\n\n" + entry + "\n__metadata :\n  version: 2\n",
			unsupported: true},
		"nested version": {data: "__metadata:\n other:\n  version: 1\n\n" + entry, unmodeled: true},
	} {
		got := parseYarnState([]byte(test.data))
		if got.Unsupported != test.unsupported || (len(got.Entries) == 1) != test.rows ||
			!test.unsupported && !test.rows && got.FormUnmodeled != test.unmodeled {
			t.Errorf(".yarn-state.yml %s: %+v, want unsupported %v, rows %v", name, got,
				test.unsupported, test.rows)
		}
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, extra := range []string{"  extra:\n    [1\n    ]#note\n", "  extra:\n    {a\n    }#note\n",
		"  extra:\n    - [1\n    ]#note\n"} {
		if got := parseYarn([]byte(berry + extra)); !got.FormUnmodeled {
			t.Errorf("Berry %q: %+v, want unmodeled", extra, got)
		}
	}
	// A file with no Classic marker that the Classic reader refuses is unmodeled, as Berry reads it
	// with js-yaml, and one with the marker is unmodeled at its first line Yarn 1's writer does not
	// emit, here the odd indentation.
	if got := parseYarn([]byte("\"unclosed\na:\t\n")); !unmodeled(got) {
		t.Errorf("Classic no marker: %+v, want unmodeled", got)
	}
	for name, data := range map[string]string{
		"tab in comment": "# yarn lockfile v1\n\na@^1:\n version \"1.0.0\"\nb@^1:\n  extra true#\ttab\n",
		"tab header":     "# yarn lockfile v1\n\na@^1:\n version \"1.0.0\"\n\tb@^1: # note\n  version \"1.0.0\"\n",
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled || got.ErrorLine != 4 {
			t.Errorf("Classic %s: %+v, want unmodeled at line 4", name, got)
		}
	}
	v6 := "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, field := range []string{"optional: True", "optional: TRUE", "optional: true"} {
		got := parsePnpm([]byte(v6 + "    " + field + "\n"))
		if got.Malformed || len(got.Entries) != 1 || got.Entries[0].DependencyType != dependencyTypeOptional {
			t.Errorf("v6 %q: %+v, want a optional", field, got)
		}
	}
	for _, field := range []string{"optional: true#note", "optional: 'false'", "optional: 1",
		"optional:\n      a: b"} {
		if got := parsePnpm([]byte(v6 + "    " + field + "\n")); !got.FormUnmodeled || got.Malformed {
			t.Errorf("v6 %q: %+v, want unmodeled", field, got)
		}
	}
	v9 := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"    optional: true#note\n"
	if got := parsePnpm([]byte(v9)); got.Malformed || len(got.Entries) != 1 {
		t.Errorf("v9 optional with a #: %+v, want a listed", got)
	}
	standalone := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: ^1.0.0\n        version:\n          |-\n            1.0.0\n" + packages
	if got := parsePnpm([]byte(standalone)); !unmodeled(got) {
		t.Errorf("pnpm standalone block header: %+v, want unmodeled", got)
	}
	if got := parsePnpmModules([]byte("layoutVersion: 5\nnote:\n  |\n    hi\nskipped:\n  - a@1.0.0\n")); !unmodeled(got) {
		t.Errorf(".modules.yaml standalone block header: %+v, want unmodeled", got)
	}
	withWindowsPaths(t, true)
	for _, paths := range []string{"C%3A%5Ca%5C..", "C%3A/a/..", "/C%3A/a/..", "flag!C%3A%5Ca%5C..", "C%3A"} {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		if got := patchedColumn(parseYarn([]byte(data))); !reflect.DeepEqual(got, []string{""}) {
			t.Errorf("Yarn on Windows %s: patched = %q, want NULL", paths, got)
		}
	}
	for patchPath, want := range map[string]string{"C:": "", "C:.": "", "C:..": "", "C:./.": "",
		"a.patch": ""} {
		record := `{"integrity": "` + integrityA + `", "path": "` + patchPath + `"}`
		result := parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`))
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("npm on Windows %q: patched = %q, want %q", patchPath, got, want)
		}
	}
}

// TestYarnAbsolutePatchPathEndingInDotSegment: Yarn reads an absolute patch path as written
// (onAbsolute in patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2), and outside Windows the system resolves a
// final `.` or `..` to a directory or fails, so such a required patch is never read and patched is
// NULL. A relative or `~/` path is joined with ppath.join, which removes those names, and Node on
// Windows resolves an absolute one the same way, so `~/patches/.` reads `patches` as `~/patches`
// does and stays patched: Yarn read it as a file to compute the locator's hash (getCandidates in
// PatchResolver.ts) before it wrote the lockfile.
func TestYarnAbsolutePatchPathEndingInDotSegment(t *testing.T) {
	for _, windows := range []bool{false, true} {
		withWindowsPaths(t, windows)
		for name, test := range map[string]struct{ version, paths, unixPatched string }{
			"Yarn 4 final .":         {"8", "/abs/patches/.", ""},
			"Yarn 4 final ..":        {"8", "/abs/patches/sub/..", ""},
			"Yarn 4 after a flag":    {"8", "flag!/abs/patches/.", ""},
			"Yarn 4 second path":     {"8", "./p.patch&/abs/patches/.", ""},
			"Yarn 3 final ..":        {"6", "/abs/patches/sub/..", ""},
			"Yarn 2 final .":         {"3", "/abs/patches/.", ""},
			"Yarn 4 project final .": {"8", "~/patches/.", "1"},
			"Yarn 4 relative ..":     {"8", "./patches/sub/..", "1"},
			"Yarn 4 absolute file":   {"8", "/abs/patches/p.patch", "1"},
			"Yarn 4 middle ..":       {"8", "/abs/patches/../p.patch", "1"},
		} {
			locator := "a@patch:a@npm%3A1.0.0#" + test.paths +
				"::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
			data := "__metadata:\n  version: " + test.version + "\n\n\"" + locator + "\":\n" +
				"  version: 1.0.0\n  resolution: \"" + locator + "\"\n"
			want := test.unixPatched
			if windows {
				want = "1"
			}
			if got := patchedColumn(parseYarn([]byte(data))); !reflect.DeepEqual(got, []string{want}) {
				t.Errorf("%s, Windows %v: patched = %q, want %q", name, windows, got, want)
			}
		}
	}
}

// TestSolRound28Inputs: Node's win32 resolve keeps a UNC share's root, which is a directory.
func TestSolRound28Inputs(t *testing.T) {
	withWindowsPaths(t, true)
	for patchPath, want := range map[string]string{"//server/share": "", "//server/share/dir/..": "",
		`\\\\server\\share`: "", "a.patch": ""} {
		record := `{"integrity": "` + integrityA + `", "path": "` + patchPath + `"}`
		result := parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`))
		if got := patchedColumn(result); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("npm on Windows %q: patched = %q, want %q", patchPath, got, want)
		}
	}
}

// TestGrokRound28Inputs: a comment no deeper than a block scalar's key ends it, arborist refuses a
// patch path outside the project before reading it, and Yarn reads a backslash as a separator only
// on Windows.
func TestGrokRound28Inputs(t *testing.T) {
	for name, modules := range map[string]string{
		"before content": "layoutVersion: 5\nnote: |\n# comment\n  text\nskipped:\n  - real@1.0.0\n",
		"after content":  "layoutVersion: 5\nnote: |\n  a\n# comment\n  text\nskipped:\n  - real@1.0.0\n",
	} {
		// js-yaml refuses the deeper line as bad indentation, which is no tab, escape or repeat.
		if got := parsePnpmModules([]byte(modules)); !unmodeled(got) {
			t.Errorf(".modules.yaml %s: %+v, want unmodeled", name, got)
		}
	}
	ended := "layoutVersion: 5\nnote: |\n  a\n# comment\nskipped:\n  - real@1.0.0\n"
	if got := parsePnpmModules([]byte(ended)); got.Malformed || len(got.SkippedKeys) != 1 {
		t.Errorf(".modules.yaml comment then a key: %+v, want real@1.0.0 skipped", got)
	}
	lock := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"    deprecated: |\n    # comment\n      text\n  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	if got := parsePnpm([]byte(lock)); !unmodeled(got) {
		t.Errorf("pnpm comment at the key's column: %+v, want unmodeled", got)
	}
	npm := func(patchPath string) []string {
		record := `{"integrity": "` + integrityA + `", "path": "` + patchPath + `"}`
		return patchedColumn(parseNPMPatched([]byte(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + record + `}}}`)))
	}
	yarn := func(paths string) []string {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
		return patchedColumn(parseYarn([]byte("__metadata:\n  version: 8\n\n\"" + locator +
			"\":\n  version: 1.0.0\n  resolution: \"" + locator + "\"\n")))
	}
	for _, windows := range []bool{false, true} {
		withWindowsPaths(t, windows)
		for _, patchPath := range []string{"../a.patch", "/etc/passwd", "a/../../b.patch", "..a.patch",
			"C:/a.patch"} {
			if windows || patchPath != "C:/a.patch" {
				if got := npm(patchPath); !reflect.DeepEqual(got, []string{""}) {
					t.Errorf("npm (windows %v) %q: patched = %q, want NULL", windows, patchPath, got)
				}
			}
		}
		// No npm file says a record was applied, so a path arborist reads is NULL too.
		for _, patchPath := range []string{"patches/a.patch", "a/../a.patch", "a.patch/", `a\\..`} {
			if got := npm(patchPath); !reflect.DeepEqual(got, []string{""}) {
				t.Errorf("npm (windows %v) %q: patched = %q, want NULL", windows, patchPath, got)
			}
		}
		want := []string{patchedYes}
		if windows {
			want = []string{""}
		}
		if got := yarn("a.patch%5C"); !reflect.DeepEqual(got, want) {
			t.Errorf("Yarn (windows %v) a.patch\\: patched = %q, want %q", windows, got, want)
		}
	}
	// On Linux and macOS `C:/a.patch` is a relative path in the project.
	withWindowsPaths(t, false)
	if got := npm("C:/a.patch"); !reflect.DeepEqual(got, []string{""}) {
		t.Errorf("npm C:/a.patch elsewhere: patched = %q, want NULL", got)
	}
}

// TestSolRound29Inputs: Yarn on Windows turns a UNC path into `/unc/server/share` (toPortablePathWin32
// at 4.9.2), so a share's root is a directory there and a file under it is read.
func TestSolRound29Inputs(t *testing.T) {
	yarn := func(paths string) []string {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::locator=w%40workspace%3A.&version=1.0.0&hash=abc"
		return patchedColumn(parseYarn([]byte("__metadata:\n  version: 8\n\n\"" + locator +
			"\":\n  version: 1.0.0\n  resolution: \"" + locator + "\"\n")))
	}
	withWindowsPaths(t, true)
	for _, paths := range []string{"//server/share", "//server/share/a/..", "%5C%5Cserver%5Cshare",
		"%5C%5Cserver%5Cshare%5Ca%5C..", "//server", "//server/share/..", "//./C%3A"} {
		if got := yarn(paths); !reflect.DeepEqual(got, []string{""}) {
			t.Errorf("Yarn on Windows %s: patched = %q, want NULL", paths, got)
		}
	}
	for _, paths := range []string{"//server/share/a.patch", "%5C%5Cserver%5Cshare%5Cp%5Ca.patch",
		"//./C%3A/a.patch"} {
		if got := yarn(paths); !reflect.DeepEqual(got, []string{patchedYes}) {
			t.Errorf("Yarn on Windows %s: patched = %q, want applied", paths, got)
		}
	}
}

// TestCodeRabbitRound29Inputs: js-yaml reads a sequence's items at its first item's column only,
// so an item at another column, which it refuses or folds into the item above, is not modeled,
// and Berry is told apart by an explicit `? __metadata` key too.
func TestCodeRabbitRound29Inputs(t *testing.T) {
	for _, modules := range []string{"layoutVersion: 5\nskipped:\n  - foo@1.0.0\n-\tbar@1.0.0\n",
		"layoutVersion: 5\nskipped:\n- foo@1.0.0\n  - bar@1.0.0\n"} {
		if got := parsePnpmModules([]byte(modules)); !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf(".modules.yaml %q: %+v, want unmodeled at line 4", modules, got)
		}
	}
	for _, modules := range []string{"layoutVersion: 5\nskipped:\n  - foo@1.0.0\n  -\tbar@1.0.0\n",
		"layoutVersion: 5\nskipped:\n- foo@1.0.0\n- bar@1.0.0\n"} {
		if got := parsePnpmModules([]byte(modules)); got.Malformed || len(got.SkippedKeys) != 2 {
			t.Errorf(".modules.yaml %q: %+v, want two skipped", modules, got)
		}
	}
	for _, header := range []string{"? __metadata\n:\n", "? \"__metadata\"\n:\n"} {
		berry := header + "  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
		if got := parseYarn([]byte(berry)); got.Malformed || len(got.Entries) != 1 ||
			got.Entries[0].LockfileVersion != "8" {
			t.Errorf("Berry with %q: %+v, want a listed at version 8", header, got)
		}
	}
}

// TestGrokRound29Inputs: an explicit `? __metadata` key in .yarn-state.yml is the same key as
// `__metadata:`, and a later one replaces the first, as in yarn.lock. One with a tab, or with no
// `:` line after it, is undecided.
func TestGrokRound29Inputs(t *testing.T) {
	entry := "\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for name, test := range map[string]struct {
		data              string
		unsupported, rows bool
	}{
		"explicit first":    {data: "? __metadata\n:\n  version: 1\n\n" + entry, rows: true},
		"explicit tab":      {data: "?\t__metadata\n:\n  version: 1\n\n" + entry},
		"explicit later":    {data: "__metadata:\n  version: 1\n\n" + entry + "\n? \"__metadata\"\n:\n  version: 2\n", unsupported: true},
		"single quoted":     {data: "__metadata:\n  version: 1\n\n" + entry + "\n'__metadata':\n  version: 2\n", unsupported: true},
		"explicit no colon": {data: "? __metadata\n  version: 1\n\n" + entry},
	} {
		got := parseYarnState([]byte(test.data))
		if got.Unsupported != test.unsupported || (len(got.Entries) == 1) != test.rows ||
			!test.unsupported && !test.rows && (!got.Undecided || got.Malformed) {
			t.Errorf(".yarn-state.yml %s: %+v, want unsupported %v, rows %v", name, got,
				test.unsupported, test.rows)
		}
	}
}

// TestGeminiRound29Inputs: js-yaml writes `? key` only for a long single-line key, so an explicit
// key that is a block scalar, a flow collection or empty, or one where the reader expects none,
// leaves a lockfile or .yarn-state.yml undecided and .modules.yaml unread, a block scalar after
// `: - ` opens in .modules.yaml, and `__metadata` in .yarn-state.yml is a mapping at one
// indentation.
func TestGeminiRound29Inputs(t *testing.T) {
	resolution := "resolution: {integrity: " + integrityA + "}\n"
	for name, data := range map[string]string{
		"block key":  "lockfileVersion: '9.0'\npackages:\n ? |\n  fake@1.0.0:\n    " + resolution + " : 1\n",
		"folded key": "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    " + resolution + "    ? >\n      dev: true\n    : 1\n",
		"flow key":   "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    " + resolution + "    ? [x]\n    : 1\n",
		"empty key":  "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    " + resolution + "    ?\n    : 1\n",
		"compact deep": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ? a\n      : version: |\n          1.0.0\n" +
			"packages:\n  a@1.0.0:\n    " + resolution,
	} {
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.Malformed {
			t.Errorf("pnpm %s: %+v, want unmodeled", name, got)
		}
	}
	state := "__metadata:\n  version: 1\n"
	for name, test := range map[string]struct {
		data      string
		undecided bool
	}{
		"block key":    {state + "\"a@npm:1.0.0\":\n ? |\n  locations:\n    - \"node_modules/a\"\n : 1\n", true},
		"compact list": {state + "\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n  extra:\n    ? x\n    : - |\n        text\n", true},
		"dedented":     {"__metadata:\n    version: 1\n  version: 2\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n", false},
		"not a key":    {"__metadata:\n  version: 1\n  not a key\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n", false},
	} {
		if got := parseYarnState([]byte(test.data)); got.Malformed || got.FormUnmodeled == test.undecided ||
			got.Undecided != test.undecided {
			t.Errorf(".yarn-state.yml %s: %+v, want undecided %v and unmodeled otherwise", name, got, test.undecided)
		}
	}
	modules := "layoutVersion: 5\nextra:\n  ? x\n  : - |\n      skipped:\n      - fake@1.0.0\nskipped:\n  - a@1.0.0\n"
	// pnpm writes no explicit key there, so the file is not modeled at the `? x` line.
	if got := parsePnpmModules([]byte(modules)); !unmodeled(got) || got.ErrorLine != 3 {
		t.Errorf(".modules.yaml block after `: - `: %+v, want unmodeled at line 3", got)
	}
	if got := parsePnpmModules([]byte("layoutVersion: 5\n? |\n  skipped:\n: 1\n")); !unmodeled(got) {
		t.Errorf(".modules.yaml block key: %+v, want unmodeled", got)
	}
	berry := "__metadata:\n  version: 8\n\n? |\n  \"a@npm:^1\":\n:\n  version: 1.0.0\n"
	if got := parseYarn([]byte(berry)); !got.Undecided || got.Malformed {
		t.Errorf("Berry block key: %+v, want undecided", got)
	}
	// Sol and Gemini's UNC inputs as written.
	withWindowsPaths(t, true)
	for _, paths := range []string{"%5C%5Cserver", "flag!%5C%5Cserver%5Cshare"} {
		locator := "a@patch:a@npm%3A1.0.0#" + paths + "::version=1.0.0&hash=abc"
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		if got := patchedColumn(parseYarn([]byte(data))); !reflect.DeepEqual(got, []string{""}) {
			t.Errorf("Yarn on Windows %s: patched = %q, want NULL", paths, got)
		}
	}
}

// TestBlockScalarTabLine: js-yaml counts only spaces in a block scalar's indentation and skips the
// rest of a line of spaces and a tab as white space, so such a line is text when its spaces reach
// the content's indentation or set it, and otherwise ends the scalar as a comment does: a sibling
// key after it is read, and a line deeper than the key is refused.
func TestBlockScalarTabLine(t *testing.T) {
	lock := func(deprecated string) []byte {
		return []byte("lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    deprecated: |\n" + deprecated +
			"    resolution: {integrity: " + integrityA + "}\n")
	}
	for name, deprecated := range map[string]string{
		"tab after content":          "      hello\n\t\n",
		"spaces and a tab after":     "      hello\n  \t\n",
		"tab line sets the indent":   "      \t\n      hello\n",
		"tab line at the key column": "    \t\n",
	} {
		if got := briefs(parsePnpm(lock(deprecated))); !reflect.DeepEqual(got, []string{"a@1.0.0 -/- remote - ++"}) {
			t.Errorf("pnpm %s: %q, want a@1.0.0 listed", name, got)
		}
	}
	// A tab before a comment, after a comment or not, ends the scalar as the comment alone does,
	// as skipSeparationSpace skips both (loader.js at 4.1.0).
	for name, deprecated := range map[string]string{
		"tab before a comment":               "      hello\n     \t# note\n",
		"tab before a comment after another": "      hello\n     # note\n     \t# more\n",
	} {
		if got := briefs(parsePnpm(lock(deprecated))); !reflect.DeepEqual(got, []string{"a@1.0.0 -/- remote - ++"}) {
			t.Errorf("pnpm %s: %q, want a@1.0.0 listed", name, got)
		}
	}
	if got := parsePnpm(lock("      hello\n\t\n      more\n")); !unmodeled(got) {
		t.Errorf("pnpm deeper line after a tab line: %+v, want unmodeled", got)
	}
	modules := "layoutVersion: 5\nnote: |\n  a\n\t\nskipped:\n  - real@1.0.0\n"
	if got := parsePnpmModules([]byte(modules)); got.Malformed || len(got.SkippedKeys) != 1 {
		t.Errorf(".modules.yaml tab line then a key: %+v, want real@1.0.0 skipped", got)
	}
}

// TestExplicitKeyFormsOutsideTheReadSet: each YAML reader reads an explicit key only as `? key` at
// the level its writer puts one, with no tab, and the `:` line after it with no tab. js-yaml reads
// the other forms too, so a file with one is never malformed: a tab after `?` or before the `:` in
// pnpm-lock.yaml, or an explicit importer key, is js_lockfile_form_unmodeled, and a tab before the
// `:` in .yarn-state.yml, or before `? __metadata` in a yarn.lock, leaves the file undecided. A comment straight after a quoted `? "__metadata"` is cut as js-yaml
// cuts it, so the file is read as Berry.
func TestExplicitKeyFormsOutsideTheReadSet(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	importers := "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      foo:\n" +
		"        specifier: ^1.0.0\n        version: 1.0.0\n\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"packages ?<tab>":  {importers + "packages:\n  ?\tfoo@1.0.0\n  :\n" + resolution + "\nsnapshots:\n  foo@1.0.0: {}\n", 11},
		"snapshots ?<tab>": {importers + "packages:\n  foo@1.0.0:\n" + resolution + "\nsnapshots:\n  ?\tfoo@1.0.0\n  : {}\n", 15},
		"packages <tab>:":  {importers + "packages:\n  ? foo@1.0.0\n  \t:\n" + resolution + "\nsnapshots:\n  foo@1.0.0: {}\n", 11},
		"snapshots <tab>:": {importers + "packages:\n  foo@1.0.0:\n" + resolution + "\nsnapshots:\n  ? foo@1.0.0\n  \t: {}\n", 15},
		"importers ? key":  {"lockfileVersion: '9.0'\n\nimporters:\n  ? .\n  :\n    dependencies: {}\n", 4},
	} {
		if got := parsePnpm([]byte(test.data)); !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line {
			t.Errorf("pnpm %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	state := "? __metadata\n\t:\n  version: 2\n\n\"foo@npm:1.0.0\":\n  locations:\n    - \"node_modules/foo\"\n"
	if got := parseYarnState([]byte(state)); !got.Undecided || got.Malformed || got.ErrorLine != 1 {
		t.Errorf(".yarn-state.yml <tab>:: %+v, want undecided at line 1", got)
	}
	entry := "\"foo@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n"
	if got := parseYarn([]byte(entry + "\n\t? __metadata\n:\n  version: 6\n")); !got.Undecided ||
		got.Malformed || got.ErrorLine != 5 {
		t.Errorf("yarn.lock <tab>? __metadata: %+v, want undecided at line 5", got)
	}
	for _, header := range []string{"? \"__metadata\"#note\n", "? '__metadata'#note\n"} {
		got := parseYarn([]byte(header + ":\n  version: 8\n\n" + entry))
		if got.Malformed || got.Undecided || got.CommentLines != 1 ||
			!reflect.DeepEqual(briefs(got), []string{"foo@1.0.0 -/- remote - -"}) {
			t.Errorf("yarn.lock %q: %+v, want foo listed with one comment line", header, got)
		}
	}
	// A key under spaces is nested, as Yarn 1 reads a mapping under an entry, so an indented
	// `"__metadata":` does not mark a Classic file as Berry.
	classic := "# yarn lockfile v1\n\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n" +
		"  \"__metadata\":\n    note x\n"
	if got := parseYarn([]byte(classic)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("Classic with a nested __metadata: %+v, want foo listed", got)
	}
}

// TestDevEnginesUnionIsBounded: a devEngines range longer than maxEnginesRangeLen, such as a union
// of many short numeric alternatives in a manifest within the size cap, is not evaluated, so its
// memory stays bounded, and the pin is flagged as unchecked. A short union is still read.
func TestDevEnginesUnionIsBounded(t *testing.T) {
	manifest := func(versionRange string) []byte {
		return []byte(`{"packageManager": "pnpm@2.0.0", "devEngines": {"packageManager": {"name": "pnpm", "version": "` +
			versionRange + `"}}}`)
	}
	union := strings.Repeat("1||", (maxLockfileSize-200)/3) + "2"
	data := manifest(union)
	result, allocated := allocatedBy(parseManifest, data)
	if !raceEnabled && allocated > 64<<20 {
		t.Errorf("a %d-byte union allocated %d bytes", len(data), allocated)
	}
	if !result.EnginesUnchecked {
		t.Errorf("a long union: %+v, want unchecked", result)
	}
	if got := parseManifest(manifest("1 || 2")); got.EnginesUnchecked || len(got.Entries) != 1 {
		t.Errorf("a short union: %+v, want the pin listed and checked", got)
	}
}

// TestPnpm11DocumentSplit: pnpm 11 splits a lockfile only at exact `---` lines, so a second marker
// with a comment after it, or a first one, is js_lockfile_form_unmodeled, and a file that starts with
// `---` and has the setup document alone, its trailing empty document trimmed off, is the setup
// document, as pnpm 11 reads it by its root importer's configDependencies.
func TestPnpm11DocumentSplit(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	setup := "lockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      cfg:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n" + resolution
	main := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  a@1.0.0:\n" + resolution
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"second marker with a comment": {"---\n" + setup + "--- # main\n" + main, 12},
		"first marker with a comment":  {"--- # setup\n" + setup + "---\n" + main, 12},
	} {
		if got := parsePnpm([]byte(test.data)); !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	trimmed := parsePnpm([]byte("---\n" + setup))
	clean(t, trimmed)
	if got := briefs(trimmed); !reflect.DeepEqual(got, []string{"cfg@1.0.0 direct_root/config remote - ++"}) {
		t.Errorf("trimmed setup document: entries = %q, want cfg as a config dependency", got)
	}
	both := parsePnpm([]byte("---\n" + setup + "---\n" + main))
	clean(t, both)
	if got := briefs(both); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod remote - ++",
		"cfg@1.0.0 direct_root/config remote - ++"}) {
		t.Errorf("both documents: entries = %q", got)
	}
}

// TestClassicReadsOnlyTheWritersLayout: a Classic file is read only when each line is one Yarn
// 1.22.22's stringify.js writes, where it writes it. A header after leading spaces, a field Yarn
// 1's lexer reads with a colon, spaces around one or a quoted key the writer leaves bare, a header
// with no space after its commas, an indented line after a blank or comment line, which ends the
// whole file in Yarn 1's parser, and a block with no line under it are unmodeled at their line,
// and nothing is listed. An empty block written as its level's spaces is read.
func TestClassicReadsOnlyTheWritersLayout(t *testing.T) {
	const marker = "# yarn lockfile v1\n\n"
	fields := "  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\"\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"header after leading spaces": {" foo@^1.0.0:\n" + fields + "\n" + marker, 1},
		"header after two spaces":     {"  foo@^1.0.0:\n" + fields + "\n" + marker, 1},
		"quoted name key":             {marker + "foo@^1.0.0:\n  \"name\" \"real-pkg\"\n" + fields, 4},
		"colon after a key":           {marker + "foo@^1.0.0:\n  version \"1.0.0\"\n  resolved:\"https://evil.example/f.tgz\"\n", 5},
		"spaces around a colon":       {marker + "foo@^1.0.0:\n  version \"1.0.0\"\n  resolved : \"https://evil.example/f.tgz\"\n", 5},
		"quoted resolved key":         {marker + "foo@^1.0.0:\n  version \"1.0.0\"\n  \"resolved\" \"https://evil.example/f.tgz\"\n", 5},
		"two keys on a value":         {marker + "foo@^1.0.0:\n  version, resolved \"1.0.0\"\n", 4},
		"unquoted commas":             {marker + "foo@^1.0.0,bar@^1.0.0:\n" + fields, 3},
		"quoted commas":               {marker + "\"@s/foo@^1.0.0\",\"@s/bar@^1.0.0\":\n" + fields, 3},
		"blank line inside an entry":  {marker + "foo@^1.0.0:\n  version \"1.0.0\"\n\n  resolved \"https://evil.example/f.tgz\"\n", 6},
		"comment inside an entry":     {marker + "foo@^1.0.0:\n  version \"1.0.0\"\n# note\n  resolved \"https://evil.example/f.tgz\"\n", 6},
		"block with no line under it": {marker + "foo@^1.0.0:\n" + fields + "  dependencies:\n  integrity sha1-x\n", 7},
		"block at the file's end":     {marker + "foo@^1.0.0:\n" + fields + "  dependencies:\n", 6},
		"line deeper than its block":  {marker + "foo@^1.0.0:\n" + fields + "    bar \"^1.0.0\"\n", 6},
		"a later lockfile version":    {marker + "# yarn lockfile v2\nfoo@^1.0.0:\n" + fields, 3},
		// onComment trims with JavaScript's trim, which strips U+FEFF, as Go's TrimSpace does not.
		"a later version after U+FEFF":  {marker + "#\ufeffyarn lockfile v2\nfoo@^1.0.0:\n" + fields, 3},
		"a later version before U+FEFF": {marker + "# yarn lockfile v2\ufeff\nfoo@^1.0.0:\n" + fields, 3},
	} {
		got := parseYarn([]byte(test.data))
		if !got.FormUnmodeled || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d and nothing listed", name, got, test.line)
		}
	}
	nested := marker + "foo@^1.0.0:\n" + fields + "  dependencies:\n    bar \"^1.0.0\"\n    \"@s/baz\" \"^2.0.0\"\n" +
		"  optionalDependencies:\n    \n  uid \"\"\n\n\"@s/bar@^1.0.0\", bar@^1.0.0:\n  version \"1.0.0\"\n"
	got := parseYarn([]byte(nested))
	clean(t, got)
	if briefs := briefs(got); !reflect.DeepEqual(briefs, []string{"@s/bar@1.0.0 -/- remote - -",
		"foo@1.0.0 -/- remote registry.npmjs.org -"}) {
		t.Errorf("nested blocks: entries = %q, want @s/bar and foo", briefs)
	}
}

// TestAPatchPathWithANulIsUnknown: Node's readFile throws ERR_INVALID_ARG_VALUE for a path with a
// NUL on every platform, so arborist's #applyPatch throws EPATCHNOTFOUND for an npm patch path
// with one, and Yarn's loadPatchFiles fails to read one (patchUtils.ts at 4.9.2), and `patched` is
// NULL for both, in a yarn.lock and in .yarn-state.yml. The same Yarn paths without the NUL are
// patched, and an npm record is NULL with or without one, as no npm file says it was applied.
func TestAPatchPathWithANulIsUnknown(t *testing.T) {
	npm := func(patchPath string) string {
		return `{"lockfileVersion": 4, "packages": {"": {"dependencies": {"a": "1.0.0"}},
		  "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
		    "integrity": "` + integrityA + `", "patched": {"path": "` + patchPath + `", "integrity": "` + integrityB + `"}}}}`
	}
	locator := func(patchPath string) string {
		return "a@patch:a@npm%3A1.0.0#" + patchPath + "::locator=w%40workspace%3A.&version=1.0.0&hash=1"
	}
	berry := func(patchPath string) string {
		return "__metadata:\n  version: 8\n\n\"" + locator(patchPath) + "\":\n  version: 1.0.0\n" +
			"  resolution: \"" + locator(patchPath) + "\"\n"
	}
	state := func(patchPath string) string {
		return "__metadata:\n  version: 1\n\n\"" + locator(patchPath) + "\":\n  locations:\n    - \"node_modules/a\"\n"
	}
	for name, test := range map[string]struct {
		result parseResult
		want   string
	}{
		"npm, NUL":               {parseNPM([]byte(npm(`patches/a\u0000.patch`))), ""},
		"npm, plain":             {parseNPM([]byte(npm("patches/a.patch"))), ""},
		"yarn.lock, NUL":         {parseYarn([]byte(berry("./a%00.patch"))), ""},
		"yarn.lock, NUL in ~/":   {parseYarn([]byte(berry("~/a%00.patch"))), ""},
		"yarn.lock, plain":       {parseYarn([]byte(berry("./a.patch"))), patchedYes},
		".yarn-state.yml, NUL":   {parseYarnState([]byte(state("./a%00.patch"))), ""},
		".yarn-state.yml, plain": {parseYarnState([]byte(state("./a.patch"))), patchedYes},
	} {
		if len(test.result.Entries) != 1 || test.result.Entries[0].Patched != test.want ||
			test.result.Malformed {
			t.Errorf("%s: %+v, want one row with patched %q", name, test.result, test.want)
		}
	}
}

// TestClassicScalarFieldsAreTheWritersForms: stringify.js writes an entry's `name`, `version`,
// `resolved` and `integrity` once each, as strings (implodeEntry in src/lockfile/index.js and
// _stringify in src/lockfile/stringify.js at v1.22.22). A block that assigns one of them, which
// Yarn 1's parser reads as an object that replaces the string before it, and one written as a bare
// boolean or number, which its lexer reads as that type, are unmodeled at their line.
func TestClassicScalarFieldsAreTheWritersForms(t *testing.T) {
	const head = "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n" +
		"  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz#abc\"\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"version block":            {head + "  version:\n    nested \"1.0.0\"\n", 6},
		"resolved block":           {head + "  resolved:\n    nested \"1.0.0\"\n", 6},
		"name block":               {head + "  name:\n    nested \"1.0.0\"\n", 6},
		"integrity block":          {head + "  integrity:\n    nested \"1.0.0\"\n", 6},
		"shared block, second key": {head + "  dependencies, version:\n    bar \"^1.0.0\"\n", 6},
		"block before the scalar":  {"# yarn lockfile v1\n\nfoo@^1.0.0:\n  version:\n    x \"1\"\n  version \"1.0.0\"\n", 4},
		"name false":               {head + "  name false\n", 6},
		"name 0":                   {head + "  name 0\n", 6},
		"version true":             {"# yarn lockfile v1\n\nfoo@^1.0.0:\n  version true\n", 4},
		"version 1":                {"# yarn lockfile v1\n\nfoo@^1.0.0:\n  version 1\n", 4},
		"resolved 12":              {"# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved 12\n", 5},
		"integrity false":          {head + "  integrity false\n", 6},
	} {
		got := parseYarn([]byte(test.data))
		if !got.FormUnmodeled || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d and nothing listed", name, got, test.line)
		}
	}
	// A nested block may still hold keys named like the scalar fields, and another field may
	// still be a boolean or a number.
	for name, data := range map[string]string{
		"nested version key": head + "  dependencies:\n    version \"^1.0.0\"\n",
		"other boolean":      head + "  optional true\n",
	} {
		got := parseYarn([]byte(data))
		if got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 || got.Entries[0].Version != "1.0.0" {
			t.Errorf("%s: %+v, want foo@1.0.0 listed", name, got)
		}
	}
}

// TestACappedBunPatchSetLeavesAListedPatchUnknown: Bun inserts every patchedDependencies key in
// order and a later path replaces an earlier one (bun.lock.rs and array_hash_map.rs at
// bun-v1.4.5), and a repeat past the cap is not checked, so once the name cap stops the read, a key
// read before the cap may still be replaced by one past it, and its package's `patched` is NULL.
func TestACappedBunPatchSetLeavesAListedPatchUnknown(t *testing.T) {
	var patches strings.Builder
	patches.WriteString(`"foo@1.0.0": "patches/foo.patch"`)
	for index := 1; index < maxRecordsPerFile; index++ {
		patches.WriteString(`, "unused` + strconv.Itoa(index) + `": "p"`)
	}
	patches.WriteString(`, "foo@1.0.0": "."`)
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "patchedDependencies": {` + patches.String() + `},` +
		` "packages": {"foo": ["foo@1.0.0", "", {}, ""]}}`
	result := parseBun([]byte(data))
	if !result.Truncated || len(result.Entries) != 1 || result.Entries[0].Patched != "" {
		t.Errorf("%+v, want foo listed with patched NULL and the cap reported", result)
	}
}

// TestPnpmExplicitValueLineIsTheWritersForm: js-yaml's writeBlockMapping writes the `:` after an
// explicit key as `:` alone or `: ` and the value's first line (dumper.js at 4.1.0). With more
// spaces before that line's field, js-yaml reads the compact mapping's fields at that deeper
// column, so the file is js_lockfile_form_unmodeled at the key's line with nothing listed, rather
// than read with its later fields dropped, or malformed.
func TestPnpmExplicitValueLineIsTheWritersForm(t *testing.T) {
	snapshot := "lockfileVersion: '9.0'\npatchedDependencies:\n  foo@1.0.0:\n    hash: abc\n" +
		"    path: patches/foo@1.0.0.patch\nimporters:\n  .:\n    dependencies:\n      foo:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0(patch_hash=abc)\npackages:\n  foo@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\nsnapshots:\n  ? foo@1.0.0(patch_hash=abc)\n" +
		"  :   dependencies:\n        bar: 1.0.0\n      optional: true\n"
	packages := "lockfileVersion: '6.0'\npackages:\n  ? /foo@1.0.0(patch_hash=abc)\n  :   engines:\n" +
		"        node: '>=18'\n      resolution: {integrity: " + integrityA +
		", tarball: https://evil.example/foo-1.0.0.tgz}\n      requiresBuild: true\n      optional: true\n"
	block := "lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  :   resolution:\n        integrity: " +
		integrityA + "\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"snapshot, three spaces": {snapshot, 16},
		"package, three spaces":  {packages, 3},
		"block resolution":       {block, 3},
		"block scalar field":     {"lockfileVersion: '6.0'\npackages:\n  ? /a@1.0.0\n  :  patched: |-\n       true\n", 3},
		"two spaces":             {strings.Replace(block, ":   resolution:\n      ", ":  resolution:\n     ", 1), 3},
		// js-yaml reads `: ? key` as a compact mapping whose first key is explicit, so the field
		// is not `? resolution` or `? dependencies`.
		"compact explicit key, package": {"lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : ? resolution\n" +
			"    : {integrity: " + integrityA + "}\n", 3},
		"compact explicit key, snapshot": {strings.Replace(snapshot, "  :   dependencies:\n        bar: 1.0.0\n      optional: true\n",
			"  : ? dependencies\n    : bar: 1.0.0\n", 1), 16},
		"compact explicit key alone": {"lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : ?\n", 3},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d and nothing listed", name, got, test.line)
		}
	}
	// The writer's form is read, and so is `:` with only spaces after it, which has no field on
	// its line for the spaces to move.
	for name, colon := range map[string]string{
		"the writer's form": "  : resolution: {integrity: " + integrityA + "}\n    optional: true\n",
		"trailing spaces":   "  :   \n    resolution: {integrity: " + integrityA + "}\n    optional: true\n",
	} {
		got := parsePnpm([]byte("lockfileVersion: '6.0'\npackages:\n  ? /foo@1.0.0\n" + colon))
		if got.Undecided || got.Malformed || len(got.Entries) != 1 ||
			got.Entries[0].DependencyType != dependencyTypeOptional {
			t.Errorf("%s: %+v, want foo listed as optional", name, got)
		}
	}
}

// TestANpmPackageBundledByADependencyIsNotKnownPatched: no npm file says a patch record was
// applied, so a record reads NULL wherever the entry is, bundled by a dependency, below a
// directory with no entry or bundled by the project, while a bundled entry with no record reads 0.
// npm writes `inBundle` only as true and each key once, so any other `inBundle`, or a parent entry
// with a repeated key, makes the file not modeled.
func TestANpmPackageBundledByADependencyIsNotKnownPatched(t *testing.T) {
	patch := `"patched": {"path": "patches/sub+1.0.0.patch", "integrity": "` + integrityB + `"}`
	lockfile := func(key, sub string) string {
		return `{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {
		  "": {"name": "app", "version": "1.0.0", "dependencies": {"parent": "1.0.0"}},
		  "node_modules/parent": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz",
		    "integrity": "` + integrityA + `", "dependencies": {"sub": "1.0.0"}, "bundleDependencies": ["sub"]},
		  "` + key + `": {"version": "1.0.0", ` + sub + `}}}`
	}
	for name, test := range map[string]struct {
		data string
		want string
	}{
		"nested, bundled, patched":            {lockfile("node_modules/parent/node_modules/sub", `"inBundle": true, `+patch), ""},
		"nested, bundled, no record":          {lockfile("node_modules/parent/node_modules/sub", `"inBundle": true`), patchedNo},
		"nested, parent bundles, no inBundle": {lockfile("node_modules/parent/node_modules/sub", patch), ""},
		"two levels below the bundler":        {lockfile("node_modules/parent/node_modules/mid/node_modules/sub", patch), ""},
		"nested, no bundler above":            {strings.Replace(lockfile("node_modules/parent/node_modules/sub", patch), `, "bundleDependencies": ["sub"]`, "", 1), ""},
		"nested, bundleDependencies null":     {strings.Replace(lockfile("node_modules/parent/node_modules/sub", patch), `["sub"]`, "null", 1), ""},
		"project bundles":                     {strings.NewReplacer(`, "bundleDependencies": ["sub"]`, "", `"dependencies": {"parent": "1.0.0"}}`, `"dependencies": {"parent": "1.0.0"}, "bundleDependencies": ["parent"]}`).Replace(lockfile("node_modules/parent/node_modules/sub", patch)), ""},
		"top level, bundled":                  {lockfile("node_modules/sub", `"inBundle": true, `+patch), ""},
		// npm writes an entry for every directory a nested key is below.
		"parent has no entry":                   {lockfile("node_modules/other/node_modules/sub", patch), ""},
		"parent has no entry, no bundler":       {strings.Replace(lockfile("node_modules/other/node_modules/sub", patch), `, "bundleDependencies": ["sub"]`, "", 1), ""},
		"directory below the bundler, no entry": {lockfile("node_modules/parent/extra/node_modules/sub", patch), ""},
		// arborist takes `bundledDependencies` for `bundleDependencies` when that is absent.
		"parent bundledDependencies":                       {strings.Replace(lockfile("node_modules/parent/node_modules/sub", patch), `"bundleDependencies"`, `"bundledDependencies"`, 1), ""},
		"bundleDependencies null over bundledDependencies": {strings.Replace(lockfile("node_modules/parent/node_modules/sub", patch), `"bundleDependencies": ["sub"]`, `"bundleDependencies": null, "bundledDependencies": ["sub"]`, 1), ""},
	} {
		got := parseNPM([]byte(test.data))
		var patched []string
		for _, entry := range got.Entries {
			if entry.Name == "sub" {
				patched = append(patched, entry.Patched)
			}
		}
		if got.Malformed || got.Dropped != 0 || !reflect.DeepEqual(patched, []string{test.want}) {
			t.Errorf("%s: %+v, want sub with patched %q", name, got, test.want)
		}
	}
	for name, data := range map[string]string{
		"a string inBundle": lockfile("node_modules/parent/node_modules/sub", `"inBundle": "yes", `+patch),
		"inBundle false":    lockfile("node_modules/parent/node_modules/sub", `"inBundle": false, `+patch),
		"a repeated parent version": strings.Replace(lockfile("node_modules/parent/node_modules/sub", patch),
			`"bundleDependencies": ["sub"]`, `"bundleDependencies": ["sub"], "version": "1.0.0"`, 1),
	} {
		if got := parseNPM([]byte(data)); !unmodeled(got) {
			t.Errorf("%s: %+v, want not modeled", name, got)
		}
	}
}

// TestPnpmExplicitValueFlowOrIndicatorIsNotRead: js-yaml 4.1.0 starts no plain scalar with a flow
// indicator, `%`, `@` or a backtick (readPlainScalar), so after an explicit key's `: ` a value
// starting with one is not a field the scanner can read as `key: value`, and the file is
// js_lockfile_form_unmodeled with nothing listed, as js-yaml may read a flow collection there. A
// field among an entry's fields that starts with `,`, `]`, `}`, `%`, `@` or a backtick is a line
// js-yaml always refuses, which pnpm never writes, so the file is not modeled.
func TestPnpmExplicitValueFlowOrIndicatorIsNotRead(t *testing.T) {
	resolution := "    resolution: {tarball: https://example.org/foo.tgz}\n"
	for _, value := range []string{"[a: 1]", "]a: 1", "}a: 1", ",a: 1", "%a: 1", "@a: 1", "`a: 1", "{a: 1}", "{optional: true}", "|-", "&x a: 1"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : " + value + "\n" +
			resolution + "snapshots:\n  foo@1.0.0: {}\n"))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 3 || len(got.Entries) != 0 {
			t.Errorf("packages %q: %+v, want unmodeled at line 3", value, got)
		}
		got = parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + resolution +
			"snapshots:\n  ? foo@1.0.0\n  : " + value + "\n"))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 6 || len(got.Entries) != 0 {
			t.Errorf("snapshots %q: %+v, want unmodeled at line 6", value, got)
		}
	}
	for _, field := range []string{"]a: 1", "}a: 1", ",a: 1", "%a: 1", "@a: 1", "`a: 1"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    " + field + "\n" +
			resolution + "snapshots:\n  foo@1.0.0: {}\n"))
		if !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf("field %q: %+v, want unmodeled at line 4", field, got)
		}
	}
	// A quoted value and a comment after the colon are read.
	for _, colon := range []string{"  : 'resolution': {tarball: https://example.org/foo.tgz}\n",
		"  : # note\n" + resolution} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n" + colon +
			"snapshots:\n  foo@1.0.0: {}\n"))
		if got.Undecided || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%q: %+v, want foo listed", colon, got)
		}
	}
}

// TestPnpmExplicitKeyEmptyFlowValue: js-yaml 4.1.0 writes `{}` for an empty mapping, after `? key`
// and `: ` for a key longer than 1,024 characters (writeBlockMapping in dumper.js), so `: {}` is an
// entry with no fields, as `key: {}` is, and the file is read. A flow mapping with fields there,
// which pnpm does not write, is js_lockfile_form_unmodeled.
func TestPnpmExplicitKeyEmptyFlowValue(t *testing.T) {
	bar := "  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : {}\n" + bar +
		"snapshots:\n  bar@1.0.0: {}\n"))
	if got.Undecided || got.Malformed || len(got.Entries) != 1 || got.Entries[0].Name != "bar" {
		t.Errorf("empty: %+v, want bar listed", got)
	}
	got = parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : {}   \n  ? foo@1.0.0\n  : {}\n"))
	if !got.Malformed {
		t.Errorf("repeated: %+v, want malformed", got)
	}
	got = parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n" +
		"  : {resolution: {tarball: https://example.org/foo.tgz}}\n" + bar + "snapshots:\n  bar@1.0.0: {}\n"))
	if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 3 || len(got.Entries) != 0 {
		t.Errorf("fields: %+v, want unmodeled at line 3", got)
	}
}

// TestPnpmBlockResolutionCommaStart: js-yaml 4.1.0 starts no plain scalar with `,`
// (is_FLOW_INDICATOR in readPlainScalar), so a block resolution key or value that starts with one
// is refused, which pnpm never writes, so the file is not modeled.
func TestPnpmBlockResolutionCommaStart(t *testing.T) {
	for _, line := range []string{"      ,a: 1\n", "      a: ,b\n"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution:\n" +
			"      tarball: https://example.org/foo.tgz\n" + line + "snapshots:\n  foo@1.0.0: {}\n"))
		if !unmodeled(got) || got.ErrorLine != 6 {
			t.Errorf("%q: %+v, want unmodeled at line 6", line, got)
		}
	}
	// A comma later in a plain value is text, and a flow resolution's empty value is null.
	for _, resolution := range []string{"    resolution:\n      tarball: https://example.org/foo.tgz?a=1,2\n",
		"    resolution: {tarball: https://example.org/foo.tgz, a: , b: 1}\n"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + resolution +
			"snapshots:\n  foo@1.0.0: {}\n"))
		if got.Malformed || got.Undecided || len(got.Entries) != 1 {
			t.Errorf("%q: %+v, want foo listed", resolution, got)
		}
	}
}

// TestANpmPatchBelowALinkIsNotKnownPatched: arborist loads a link's entry after every other entry,
// and setting its root detaches each node below its path from the tree (the root setter in node.js
// and #loadFromShrinkwrap and #resolveLinks in load-virtual.js at v12.2.3), so it never extracts or
// patches an entry below a `link: true` entry, which npm does not write. That entry's `patched` is
// NULL, as every npm record is, since no npm file says a record was applied.
func TestANpmPatchBelowALinkIsNotKnownPatched(t *testing.T) {
	data := `{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {
	  "": {"name": "app", "version": "1.0.0", "dependencies": {"parent": "file:vendor/parent"}},
	  "vendor/parent": {"name": "parent", "version": "1.0.0"},
	  "node_modules/parent": {"resolved": "vendor/parent", "link": true},
	  "node_modules/parent/node_modules/sub": {"version": "1.0.0",
	    "resolved": "https://registry.npmjs.org/sub/-/sub-1.0.0.tgz", "integrity": "` + integrityA + `",
	    "patched": {"path": "patches/sub+1.0.0.patch", "integrity": "` + integrityB + `"}}}}`
	got := parseNPM([]byte(data))
	var patched []string
	for _, entry := range got.Entries {
		if entry.Name == "sub" {
			patched = append(patched, entry.Patched)
		}
	}
	if got.Malformed || !reflect.DeepEqual(patched, []string{""}) {
		t.Errorf("%+v, want sub with patched NULL", got)
	}
	// A recorded directory below the link's path, with no node_modules between them, is below the
	// link too, as is every entry under that directory, so the link above it is found by path.
	for name, extra := range map[string]string{
		"below a directory below a link": `"node_modules/parent": {"resolved": "vendor/parent", "link": true},
	  "node_modules/parent/extra": {"name": "extra", "version": "1.0.0"},
	  "node_modules/parent/extra/node_modules/sub"`,
		"below a link below a workspace": `"packages/a": {"name": "a", "version": "1.0.0"},
	  "packages/a/node_modules/parent": {"resolved": "vendor/parent", "link": true},
	  "packages/a/node_modules/parent/extra": {"name": "extra", "version": "1.0.0"},
	  "packages/a/node_modules/parent/extra/node_modules/sub"`,
	} {
		data := `{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {
	  "": {"name": "app", "version": "1.0.0"},
	  "vendor/parent": {"name": "parent", "version": "1.0.0"},
	  ` + extra + `: {"version": "1.0.0",
	    "resolved": "https://registry.npmjs.org/sub/-/sub-1.0.0.tgz", "integrity": "` + integrityA + `",
	    "patched": {"path": "patches/sub+1.0.0.patch", "integrity": "` + integrityB + `"}}}}`
		got := parseNPM([]byte(data))
		var patched []string
		for _, entry := range got.Entries {
			if entry.Name == "sub" {
				patched = append(patched, entry.Patched)
			}
		}
		if got.Malformed || !reflect.DeepEqual(patched, []string{""}) {
			t.Errorf("%s: %+v, want sub with patched NULL", name, got)
		}
	}
	// A record below a workspace member reads NULL too.
	data = `{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {
	  "": {"name": "app", "version": "1.0.0"},
	  "packages/a": {"name": "a", "version": "1.0.0"},
	  "packages/a/node_modules/sub": {"version": "1.0.0",
	    "resolved": "https://registry.npmjs.org/sub/-/sub-1.0.0.tgz", "integrity": "` + integrityA + `",
	    "patched": {"path": "patches/sub+1.0.0.patch", "integrity": "` + integrityB + `"}}}}`
	got = parseNPM([]byte(data))
	patched = nil
	for _, entry := range got.Entries {
		if entry.Name == "sub" {
			patched = append(patched, entry.Patched)
		}
	}
	if got.Malformed || !reflect.DeepEqual(patched, []string{""}) {
		t.Errorf("workspace member: %+v, want sub with patched NULL", got)
	}
}

// TestPnpmLineUnderAClosedValueIsMalformed: js-yaml refuses a line deeper than a mapping after a
// value that ends on its key's line, a flow collection or a quoted scalar ("bad indentation of a
// mapping entry" in readBlockMapping at 4.1.0), so a field under `key: {}` or an explicit key's
// `: {}` makes the file malformed at that line rather than skipped. A plain scalar takes a deeper
// line in, and a line at the mapping's own indentation is its next key.
func TestPnpmLineUnderAClosedValueIsMalformed(t *testing.T) {
	bar := "  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"packages {}":          {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {}\n    resolution: {tarball: https://example.org/foo.tgz}\n" + bar, 4},
		"packages explicit {}": {"lockfileVersion: '9.0'\npackages:\n  ? foo@1.0.0\n  : {}\n    resolution: {tarball: https://example.org/foo.tgz}\n" + bar, 5},
		"packages quoted":      {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: 'x'\n    resolution: {tarball: https://example.org/foo.tgz}\n" + bar, 3},
		"packages [] deeper":   {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: []\n      resolution: {tarball: https://example.org/foo.tgz}\n" + bar, 3},
		"snapshots {}":         {"lockfileVersion: '9.0'\npackages:\n" + bar + "snapshots:\n  bar@1.0.0: {}\n    dependencies:\n      baz: 1.0.0\n", 7},
		"snapshots explicit":   {"lockfileVersion: '9.0'\npackages:\n" + bar + "snapshots:\n  ? bar@1.0.0\n  : {}\n    dependencies:\n      baz: 1.0.0\n", 8},
		"importer {}":          {"lockfileVersion: '9.0'\nimporters:\n  .: {}\n    dependencies:\n      bar:\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n" + bar, 4},
		"field {}":             {"lockfileVersion: '9.0'\npackages:\n" + bar + "    engines: {}\n      node: '>=18'\n", 6},
		"compact field {}":     {"lockfileVersion: '9.0'\npackages:\n  ? bar@1.0.0\n  : engines: {}\n      node: '>=18'\n    resolution: {tarball: https://example.org/bar.tgz}\n", 5},
		"top-level {}":         {"lockfileVersion: '9.0'\npatchedDependencies: {}\n  a@1.0.0:\n    hash: abc\npackages:\n" + bar, 3},
	} {
		got := parsePnpm([]byte(test.data))
		if !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A key at the closed mapping's indentation, a plain value's next field, and a block value's
	// fields are read.
	for name, data := range map[string]string{
		"next entry":     "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: {}\n" + bar,
		"next field":     "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    engines: {node: '>=18'}\n    resolution: {tarball: https://example.org/bar.tgz}\n",
		"explicit field": "lockfileVersion: '9.0'\npackages:\n  ? bar@1.0.0\n  : engines: {node: '>=18'}\n    resolution: {tarball: https://example.org/bar.tgz}\n",
		"back out":       "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n    os: [darwin]\nsnapshots:\n  bar@1.0.0: {}\n",
	} {
		got := parsePnpm([]byte(data))
		if got.Malformed || got.Undecided || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want bar listed", name, got)
		}
	}
}

// TestPnpmFlowCollectionFieldLineIsUnmodeled: js-yaml reads a flow collection that starts a line
// among a `packages:` or `snapshots:` entry's fields as a complex key, keyed by its string
// (storeMappingPair at 4.1.0), or refuses it, and pnpm's writer emits neither, so the file is
// js_lockfile_form_unmodeled at that line with nothing listed.
func TestPnpmFlowCollectionFieldLineIsUnmodeled(t *testing.T) {
	resolution := "    resolution: {tarball: https://example.org/bar.tgz}\n"
	for _, field := range []string{"[a: 1]", "{a: 1}", "[resolution]: {tarball: https://example.org/x.tgz}", "{a: 1}: b", "[a"} {
		got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    " + field + "\n" + resolution))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 4 || len(got.Entries) != 0 {
			t.Errorf("packages %q: %+v, want js_lockfile_form_unmodeled at line 4", field, got)
		}
		got = parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n" + resolution +
			"snapshots:\n  bar@1.0.0:\n    " + field + "\n"))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 7 || len(got.Entries) != 0 {
			t.Errorf("snapshots %q: %+v, want js_lockfile_form_unmodeled at line 7", field, got)
		}
	}
}

// TestPnpmLineUnderAClosedSequenceItemIsMalformed: js-yaml refuses a line deeper than a sequence's
// dash after an item that ends on the dash's line, a flow collection or a quoted scalar ("bad
// indentation of a sequence entry" in readBlockSequence at 4.1.0), and a line deeper than a
// compact mapping's key after such a value, so the file is malformed at that line. A next item at
// the dash's column and the compact mapping's next key are read, and a plain item's next line,
// which js-yaml folds into the item and pnpm never writes, is js_lockfile_form_unmodeled.
func TestPnpmLineUnderAClosedSequenceItemIsMalformed(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"flow item":          {head + "    os:\n      - {}\n        cpu: x64\n", 7},
		"quoted item":        {head + "    os:\n      - 'darwin'\n        - linux\n", 7},
		"flow sequence item": {head + "    os:\n      - [darwin]\n          linux\n", 7},
		"nested dash":        {head + "    os:\n      - - {}\n          x: 1\n", 7},
		"compact mapping":    {head + "    os:\n      - a: {}\n          b: 1\n", 7},
	} {
		got := parsePnpm([]byte(test.data))
		if !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	for name, tail := range map[string]string{
		"next item":           "    os:\n      - {}\n      - 'linux'\n    cpu: [x64]\n",
		"inner next item":     "    os:\n      - - {}\n        - x\n",
		"compact next key":    "    os:\n      - a: {}\n        b: 1\n",
		"back to the entries": "    os:\n      - 'darwin'\n  baz@1.0.0:\n    resolution: {tarball: https://example.org/baz.tgz}\n",
	} {
		got := parsePnpm([]byte(head + tail))
		if got.Malformed || got.Undecided || got.FormUnmodeled || len(got.Entries) == 0 {
			t.Errorf("%s: %+v, want read", name, got)
		}
	}
	if got := parsePnpm([]byte(head + "    os:\n      - darwin\n        linux\n")); !got.FormUnmodeled ||
		got.ErrorLine != 7 || len(got.Entries) != 0 {
		t.Errorf("plain item: %+v, want js_lockfile_form_unmodeled at line 7", got)
	}
}

// TestPnpmLineUnderAClosedFlowItemIsMalformed: js-yaml refuses a line deeper than a sequence's
// dash after a flow item, `{a: 1}` and `[a: 1]` included, and a line deeper than a quoted value
// on its own line ("bad indentation" in readBlockSequence and readBlockMapping at 4.1.0), so the
// line is malformed whatever the item holds.
func TestPnpmLineUnderAClosedFlowItemIsMalformed(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, data := range map[string]string{
		"flow mapping item":        head + "    os:\n      - {a: 1}\n        cpu: x64\n",
		"flow mapping item quoted": head + "    os:\n      - {a: '1'}\n       cpu: x64\n",
		"flow sequence item":       head + "    os:\n      - [a: 1]\n        cpu: x64\n",
		"quoted value line":        head + "    os:\n      'darwin'\n        cpu: x64\n",
	} {
		if got := parsePnpm([]byte(data)); !unmodeled(got) || got.ErrorLine != 7 {
			t.Errorf("%s: %+v, want unmodeled at line 7", name, got)
		}
	}
	// The next key is read. A plain value on its own line takes a deeper line in, which pnpm
	// never writes, so that line is js_lockfile_form_unmodeled.
	if got := parsePnpm([]byte(head + "    os:\n      darwin\n        linux\n")); !got.FormUnmodeled ||
		got.ErrorLine != 7 {
		t.Errorf("plain value line: %+v, want js_lockfile_form_unmodeled at line 7", got)
	}
	for name, data := range map[string]string{
		"next field": head + "    os:\n      - {a: 1}\n    cpu: [x64]\n",
	} {
		if got := parsePnpm([]byte(data)); got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want bar listed", name, got)
		}
	}
}

// TestAnUnbalancedPnpmKeyIsUnmodeled: pnpm closes every peer and patch group of a package or
// snapshot key, and its parse reads a key whose groups do not balance as a version that is no
// semver (indexOfPeersSuffix in dependency-path at v9.15.9), so such a key, a peer's closed
// `(patch_hash=` inside an unclosed group included, is js_lockfile_form_unmodeled at its line,
// rather than read as the package's own patch or as no patch. Balanced keys are read.
func TestAnUnbalancedPnpmKeyIsUnmodeled(t *testing.T) {
	entry := "    resolution: {integrity: " + integrityA + "}\n"
	for name, data := range map[string]string{
		"unclosed hash":           "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0(patch_hash=abc:\n" + entry,
		"unclosed after a peer":   "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0(react@18.2.0)(patch_hash=abc:\n" + entry,
		"peer hash in open group": "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0(bar@1.0.0(patch_hash=abc):\n" + entry,
		"stray close":             "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0)(patch_hash=abc):\n" + entry,
		"quoted snapshot":         "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n" + entry + "\nsnapshots:\n\n  foo@1.0.0: {}\n\n  'foo@1.0.0(patch_hash=abc': {}\n",
	} {
		got := parsePnpm([]byte(data))
		if !got.FormUnmodeled || got.Malformed || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled", name, got)
		}
	}
	for key, want := range map[string]string{
		"/foo@1.0.0(patch_hash=abc)":            "1",
		"/foo@1.0.0(bar@1.0.0(patch_hash=abc))": "0",
		"/foo@1.0.0":                            "0",
	} {
		got := parsePnpm([]byte("lockfileVersion: '6.0'\n\npackages:\n\n  " + key + ":\n" + entry))
		var patched []string
		for _, entry := range got.Entries {
			patched = append(patched, entry.Patched)
		}
		if got.Malformed || got.FormUnmodeled || !reflect.DeepEqual(patched, []string{want}) {
			t.Errorf("%s: %+v, want patched %q", key, got, want)
		}
	}
}

// TestPnpmSequenceLineWhereAKeyIsRead: js-yaml starts no plain scalar with `-` before white space
// or the end (readPlainScalar at 4.1.0), so a `- a: 1` line where the scanner reads a key is no
// key `- a`. Beside a key whose value is on its line, it is a sequence where a mapping entry is
// due, which js-yaml refuses ("bad indentation of a mapping entry" in readBlockMapping) and pnpm
// never writes, so the file is not modeled, and malformed only for a tab before the sequence,
// part of its indentation. As the first line of an empty key's value, at its column or deeper, it is a
// sequence js-yaml reads and pnpm never writes, so the file is js_lockfile_form_unmodeled.
func TestPnpmSequenceLineWhereAKeyIsRead(t *testing.T) {
	entry := "  foo@1.0.0:\n    resolution: {tarball: https://example.org/foo.tgz}\n"
	for name, test := range map[string]struct {
		data      string
		line      int
		malformed bool
	}{
		"entry field":     {"lockfileVersion: '9.0'\npackages:\n" + entry + "    - a: 1\n", 5, false},
		"entry field tab": {"lockfileVersion: '9.0'\npackages:\n" + entry + "    -\ta: 1\n", 5, true},
		"entry key":       {"lockfileVersion: '9.0'\npackages:\n" + entry + "  - a: 1\n", 5, false},
		"top level":       {"lockfileVersion: '9.0'\npackages:\n" + entry + "- a: 1\n", 5, false},
		"bare dash":       {"lockfileVersion: '9.0'\npackages:\n" + entry + "    -\n", 5, false},
		"snapshot key":    {"lockfileVersion: '9.0'\npackages:\n" + entry + "snapshots:\n  - foo@1.0.0: {}\n", 6, false},
		"indentless":      {"lockfileVersion: '9.0'\npackages:\n" + entry + "snapshots:\n- foo@1.0.0: {}\n", 6, false},
		"importer":        {"lockfileVersion: '9.0'\nimporters:\n  - .:\n    dependencies: {}\npackages:\n" + entry, 3, false},
		"importer dep":    {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      - foo: 1.0.0\npackages:\n" + entry, 5, false},
		"top-level map":   {"lockfileVersion: '6.0'\ndependencies:\n  - foo: 1.0.0\npackages:\n" + entry, 3, false},
		"patch selector":  {"lockfileVersion: '9.0'\npatchedDependencies:\n  - foo@1.0.0:\n    hash: abc\n    path: p.patch\npackages:\n" + entry, 3, false},
		"entry value":     {"lockfileVersion: '9.0'\npackages:\n" + entry + "  bar@1.0.0:\n    - a: 1\n", 6, false},
	} {
		got := parsePnpm([]byte(test.data))
		if got.Malformed != test.malformed || got.FormUnmodeled == test.malformed || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want malformed %v, else unmodeled, at line %d", name, got, test.malformed, test.line)
		}
	}
	// A sequence under a field, as pnpm writes `os`, is read.
	if got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n" + entry + "    os:\n      - darwin\n")); got.Malformed || len(got.Entries) != 1 {
		t.Errorf("os list: %+v, want foo listed", got)
	}
}

// TestPnpmFlowCollectionKeyLineAnywhereIsUnmodeled: js-yaml reads a line that starts with a flow
// collection as a complex key keyed by its string wherever a block mapping takes a key
// (storeMappingPair at 4.1.0), so `[bar@1.0.0]:` is the package key bar@1.0.0 and
// `[autoInstallPeers]: true` the setting. pnpm writes none, so such a line in any section and at
// any column is js_lockfile_form_unmodeled, a resolution's keys included.
func TestPnpmFlowCollectionKeyLineAnywhereIsUnmodeled(t *testing.T) {
	entry := "  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"package key":         {"lockfileVersion: '9.0'\npackages:\n  [bar@1.0.0]:\n    resolution: {tarball: https://example.org/bar.tgz}\n", 3},
		"package key {":       {"lockfileVersion: '9.0'\npackages:\n  {bar: 1}: {}\n", 3},
		"snapshot key":        {"lockfileVersion: '9.0'\npackages:\n" + entry + "snapshots:\n  [bar@1.0.0]: {}\n", 6},
		"snapshot dependency": {"lockfileVersion: '9.0'\npackages:\n" + entry + "snapshots:\n  bar@1.0.0:\n    dependencies:\n      [baz]: 1.0.0\n", 8},
		"entry nested field":  {"lockfileVersion: '9.0'\npackages:\n" + entry + "    engines:\n      [node]: '>=18'\n", 6},
		"entry nested value":  {"lockfileVersion: '9.0'\npackages:\n" + entry + "    os:\n      [darwin]\n", 6},
		"patch selector":      {"lockfileVersion: '9.0'\npatchedDependencies:\n  [bar@1.0.0]:\n    hash: abc\n    path: patches/bar.patch\n", 3},
		"patch field":         {"lockfileVersion: '9.0'\npatchedDependencies:\n  bar@1.0.0:\n    [hash]: abc\n    path: patches/bar.patch\n", 4},
		"settings":            {"lockfileVersion: '9.0'\nsettings:\n  [autoInstallPeers]: true\n", 3},
		"unclosed":            {"lockfileVersion: '9.0'\nsettings:\n  [autoInstallPeers: true\n", 3},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line %d", name, got, test.line)
		}
	}
	// A resolution's keys and a value on the line after `resolution:` are unmodeled too, as
	// js-yaml reads a block `[tarball]:` key as the key `tarball`.
	for name, data := range map[string]string{
		"resolution key":  "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n      [tarball]: https://evil.example/bar.tgz\n",
		"resolution flow": "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n      {tarball: https://evil.example/bar.tgz}\n",
	} {
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.Malformed || got.ErrorLine != 5 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line 5", name, got)
		}
	}
}

// TestPnpmFlowCollectionKeyLineOutsideEntriesIsUnmodeled: a line that starts with a flow
// collection at the top level, in importers or in a version 5 or 6 top-level dependency map, which
// js-yaml reads as a complex key or refuses and pnpm never writes, is js_lockfile_form_unmodeled at
// that line, not malformed.
func TestPnpmFlowCollectionKeyLineOutsideEntriesIsUnmodeled(t *testing.T) {
	packages := "packages:\n  /bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"top level":         {"lockfileVersion: '9.0'\n[a]: 1\n" + packages, 2},
		"top level mapping": {"lockfileVersion: '9.0'\n{a: 1}: b\n" + packages, 2},
		"importer":          {"lockfileVersion: '9.0'\nimporters:\n  [.]:\n    dependencies: {}\n" + packages, 3},
		"importer map":      {"lockfileVersion: '9.0'\nimporters:\n  .:\n    [dependencies]:\n      bar:\n        specifier: 1.0.0\n        version: 1.0.0\n" + packages, 4},
		"importer dep":      {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      [bar]:\n        specifier: 1.0.0\n        version: 1.0.0\n" + packages, 5},
		"top-level map":     {"lockfileVersion: '6.0'\ndependencies:\n  [bar]: 1.0.0\n" + packages, 3},
		"top-level map {":   {"lockfileVersion: '6.0'\ndependencies:\n  {bar: 1}\n" + packages, 3},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestPnpmLineNoOpenCollectionTakes: js-yaml nests block collections by column (readBlockMapping
// and readBlockSequence at 4.1.0), so a line at a column no open collection takes is refused: a
// field deeper than a plain value on its key's line, a non-item line at a sequence's column, a
// line deeper than the key whose value closed on the line below it, a sequence item at a nested
// mapping's column and a line between two open columns. A line it folds into a plain scalar,
// which pnpm never writes, is js_lockfile_form_unmodeled, and so are a sequence where the scanner
// reads a key after an explicit key's `:` line and a flow-collection key after a dash.
func TestPnpmLineNoOpenCollectionTakes(t *testing.T) {
	entry := "  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	head := "lockfileVersion: '9.0'\npackages:\n" + entry
	patches := "lockfileVersion: '9.0'\n\npatchedDependencies:\n  a@1.0.0:\n    hash: abc\n    path: patches/a.patch\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"field under a plain value":    {head + "    name: bar\n      extra: 1\n", 6},
		"field under a quoted line":    {head + "    os:\n      'darwin'\n      cpu: x64\n", 7},
		"field after a flow item":      {head + "    os:\n      - {a: 1}\n      cpu: x64\n", 7},
		"field after a plain item":     {head + "    os:\n      - darwin\n      cpu: x64\n", 7},
		"line under a bare value":      {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    hello\n    name: foo\n" + entry, 4},
		"item under a plain value":     {head + "    name: bar\n      - a: 1\n", 6},
		"item at an importer's fields": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: ^1.0.0\n        version: 1.0.0\n        - a: 1\npackages:\n" + entry, 8},
		"line between columns":         {patches + "   extra: x\n", 7},
		"item after nested fields":     {head + "    engines:\n      node: '>=18'\n    - a\n", 7},
	} {
		got := parsePnpm([]byte(test.data))
		if !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"plain value continued":    {head + "    name: bar\n      baz\n", 6},
		"patch hash continued":     {patches + "      def\n", 7},
		"sequence after compact :": {"lockfileVersion: '9.0'\npackages:\n  ? bar@1.0.0\n  : os:\n    - darwin\n", 5},
		"sequence after bare :":    {"lockfileVersion: '9.0'\npackages:\n  ? bar@1.0.0\n  :\n    - a: 1\n", 5},
		"flow mapping key item":    {head + "    os:\n      - {a: 1}: b\n", 6},
		"flow sequence key item":   {head + "    os:\n      - [1]: b\n", 6},
		"flow sequence resolution": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: [a, b]\n    name: foo\n" + entry, 4},
		"flow sequence flag":       {head + "    dev: [true]\n    name: bar\n", 5},
		"bare entry value":         {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    hello\n" + entry, 4},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line %d", name, got, test.line)
		}
	}
	for name, data := range map[string]string{
		"sequence items":         head + "    transitivePeerDependencies:\n      - supports-color\n      - 'debug'\n    cpu: [x64]\n",
		"explicit key and field": "lockfileVersion: '9.0'\npackages:\n  ? bar@1.0.0\n  : resolution: {tarball: https://example.org/bar.tgz}\n    cpu: [x64]\n",
		"nested then next entry": head + "    engines:\n      node: '>=18'\n  baz@1.0.0:\n    resolution: {tarball: https://example.org/baz.tgz}\n",
	} {
		got := parsePnpm([]byte(data))
		if got.Malformed || got.FormUnmodeled || got.Undecided || len(got.Entries) == 0 {
			t.Errorf("%s: %+v, want read", name, got)
		}
	}
}

// TestAYarnPatchSourceNoFetcherSupportsIsUnknown: PatchFetcher fetches a patch's source before it
// applies the patch (PatchFetcher.ts at @yarnpkg/cli/4.9.2), and neither npm fetcher supports an
// `npm:` source whose selector semver.valid refuses, or whose bindings name no `__archiveUrl`, so
// such a patch leaves patched NULL. So do a `virtual:` source, one with a protocol no fetcher
// supports, and a `file:` source with no `locator` binding, which parseFileStyleRange refuses. A
// parent no fetcher supports leaves patched NULL too, and the source still gives the row its kind
// and location.
func TestAYarnPatchSourceNoFetcherSupportsIsUnknown(t *testing.T) {
	for locator, want := range map[string][3]string{
		"a@patch:a@npm%3Anot-a-version#~/a.patch::version=1.0.0":                                                                                     {"", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0%3A%3Afoo%3Dbar#~/a.patch::version=1.0.0":                                                                              {"", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0#~/a.patch::version=1.0.0":                                                                                             {"1", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0%3A%3A__archiveUrl%3Dhttps%253A%252F%252Fe.example%252Fa.tgz#~/a.patch::version=1.0.0":                                 {"1", kindRemote, "e.example"},
		"a@patch:a@npm%3A1.0.0#./a.patch::version=1.0.0&locator=app%40file%3A.%2Fvendor":                                                             {"", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0%3A%3A__archiveUrl%3Dhttps%253A%252F%252Fe.example%252Fa.tgz#./a.patch::version=1.0.0&locator=app%40file%3A.%2Fvendor": {"", kindRemote, "e.example"},
		"a@patch:a@virtual%3Aabc#~/a.patch::version=1.0.0":                                                                                           {"", "", ""},
		"a@patch:a@virtual%3Aabc%23npm%3Anot-a-semver#~/a.patch::version=1.0.0":                                                                      {"", "", ""},
		"a@patch:a@bogus%3A1.0.0#~/a.patch::version=1.0.0":                                                                                           {"", "", ""},
		"a@patch:a@file%3A../a#~/a.patch::version=1.0.0":                                                                                             {"", kindLocal, ""},
		"a@patch:a@file%3A../a%3A%3Alocator%3Dapp%2540workspace%253A.#~/a.patch::version=1.0.0":                                                      {"1", kindLocal, ""},
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		var got [][3]string
		for _, entry := range parseYarn([]byte(data)).Entries {
			got = append(got, [3]string{entry.Patched, entry.Kind, entry.Host})
		}
		if !reflect.DeepEqual(got, [][3]string{want}) {
			t.Errorf("%s: patched, kind, host = %q, want %q", locator, got, want)
		}
	}
}

// TestYarnPatchBindingsAreReadAsQuerystringReadsThem: parseSpec reads a patch's bindings with
// querystring.parse (patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2), which reads at most its first
// 1,000 fields and decodes a value decodeURIComponent refuses by a fallback this table does not
// model (maxKeys and qsUnescape in Node's lib/querystring.js). A patch with more fields reads
// patched NULL, and its source still gives the row its kind and host, and a `locator` past the
// 1,000th field is not read. A parent or a `file:` source's `locator` with a value refused so,
// which querystring.stringify never writes, leaves patched NULL too.
func TestYarnPatchBindingsAreReadAsQuerystringReadsThem(t *testing.T) {
	filler := strings.Repeat("&a=1", 1000)
	for locator, want := range map[string][3]string{
		"a@patch:a@https%3A%2F%2Fevil.example%2Fa.tgz#./a.patch::locator=app%40workspace%3A." + filler:          {"", kindRemote, "evil.example"},
		"a@patch:a@npm%3A1.0.0#./a.patch::locator=app%40workspace%3A." + filler:                                 {"", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0#~/a.patch::version=1.0.0" + strings.Repeat("&", 1000) + "locator=%2F":            {"", kindRemote, ""},
		"a@patch:a@npm%3A1.0.0#./a.patch::locator=app%40workspace%3Apackages%2F100%ZZ":                          {"", kindRemote, ""},
		"a@patch:a@file%3A../a%3A%3Alocator%3Dapp%2540workspace%253A.%25ZZ#~/a.patch::version=1.0.0":            {"", kindLocal, ""},
		"a@patch:a@npm%3A1.0.0#./a.patch::locator=app%40workspace%3A.&version=1.0.0" + strings.Repeat("&", 997): {"1", kindRemote, ""},
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		var got [][3]string
		for _, entry := range parseYarn([]byte(data)).Entries {
			got = append(got, [3]string{entry.Patched, entry.Kind, entry.Host})
		}
		if !reflect.DeepEqual(got, [][3]string{want}) {
			t.Errorf("%.120s: patched, kind, host = %q, want %q", locator, got, want)
		}
	}
}

// TestAnNPMPatchBelowALinkByPathIsUnknown: arborist detaches every node whose path is below a
// link's when it attaches the link (node.js at v12.2.3), so a patch record on an entry below a
// link with no node_modules between them, at `node_modules/parent/extra`, or below a nested link,
// is not known applied, and patched is NULL. An entry beside the link reads NULL too, as every
// npm record does, since no npm file says a record was applied.
func TestAnNPMPatchBelowALinkByPathIsUnknown(t *testing.T) {
	patched := `"patched": {"path": "patches/sub+1.0.0.patch", "integrity": "` + integrityB + `"}`
	sub := `{"name": "sub", "version": "1.0.0", "resolved": "https://registry.npmjs.org/sub/-/sub-1.0.0.tgz", "integrity": "` +
		integrityA + `", ` + patched + `}`
	for name, test := range map[string]struct {
		packages string
		want     string
	}{
		"below a top link":    {`"vendor/parent": {"name": "parent", "version": "1.0.0"}, "node_modules/parent": {"resolved": "vendor/parent", "link": true}, "node_modules/parent/extra": ` + sub, ""},
		"below a nested link": {`"vendor/parent": {"name": "parent", "version": "1.0.0"}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/parent": {"resolved": "vendor/parent", "link": true}, "node_modules/a/node_modules/parent/extra": ` + sub, ""},
		"beside a link":       {`"vendor/parent": {"name": "parent", "version": "1.0.0"}, "node_modules/parent": {"resolved": "vendor/parent", "link": true}, "node_modules/sub": ` + sub, ""},
	} {
		data := `{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {"": {"name": "app", "version": "1.0.0"}, ` +
			test.packages + `}}`
		var got []string
		for _, entry := range parseNPM([]byte(data)).Entries {
			if entry.Name == "sub" {
				got = append(got, entry.Patched)
			}
		}
		if !reflect.DeepEqual(got, []string{test.want}) {
			t.Errorf("%s: patched = %q, want %q", name, got, test.want)
		}
	}
}

// TestDeepNPMPatchedKeysBoundMemory: patched entries with deep keys under distinct parents, about
// a thousand directories each, allocate within the parse bound, and the one package they name
// reads patched NULL.
func TestDeepNPMPatchedKeysBoundMemory(t *testing.T) {
	sub := `{"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` +
		integrityA + `", "patched": {"path": "patches/a+1.0.0.patch", "integrity": "` + integrityB + `"}}`
	var data strings.Builder
	data.WriteString(`{"name": "app", "version": "1.0.0", "lockfileVersion": 4, "packages": {"": {"name": "app", "version": "1.0.0"}`)
	for index := range 1200 {
		data.WriteString(`, "node_modules/p` + strconv.Itoa(index) + "/" + strings.Repeat("x/", 1000) + `node_modules/a": ` + sub)
	}
	data.WriteString(`}}`)
	result, allocated := allocatedBy(parseNPM, []byte(data.String()))
	if result.Malformed || len(result.Entries) != 1 || result.Entries[0].Patched != "" {
		t.Errorf("result = %+v, want one entry with patched NULL", result)
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d MiB, want under 64 MiB", allocated>>20)
	}
}

// TestABerryDependencyMapOnItsKeyLine: Berry's stringifySyml writes a non-empty map as a block,
// and parseSyml reads a flow mapping on the `dependencies` line as the map, so a non-empty one is
// js_lockfile_form_unmodeled rather than read as no dependencies, which dropped the root's
// direct dependencies. An empty `{}` is an empty map.
func TestABerryDependencyMapOnItsKeyLine(t *testing.T) {
	entries := "__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n"
	for _, value := range []string{`{a: "npm:1.0.0"}`, `{ a: npm:1.0.0 }`} {
		got := parseYarn([]byte(entries + "  dependencies: " + value + "\n"))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != 11 || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want js_lockfile_form_unmodeled at line 11", value, got)
		}
	}
	got := parseYarn([]byte(entries + "  dependencies: {}\n"))
	if got.Malformed || got.FormUnmodeled || len(got.Entries) == 0 {
		t.Errorf("empty map: %+v, want read", got)
	}
}

// TestYAMLNestingFollowsJsYAML: js-yaml 4.1.0 reads a bare `-` as an item whose value starts on a
// later line and opens a sequence at every dash of `- - -`, and refuses a line with no `:` at an
// open mapping's column ("a colon is missed"), a `:` with no `? key` before it ("incomplete
// explicit mapping pair"), a block collection after a tab on its line, and an implicit key's
// plain value that holds `: ` or starts with `- ` (readBlockMapping and readBlockSequence in
// lib/loader.js), in pnpm-lock.yaml and .yarn-state.yml alike. A flow key past the colons
// yamlFlowKey tries is unmodeled, as one before them is.
func TestYAMLNestingFollowsJsYAML(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	state := "__metadata:\n  version: 1\n  nmMode: classic\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for name, data := range map[string]string{
		"bare dash then a scalar":  head + "    os:\n      - 'darwin'\n      -\n        'linux'\n",
		"bare dash then a mapping": head + "    extra:\n      -\n        a: 1\n",
		"two dashes, one bare":     head + "    extra:\n      - -\n        - a: 1\n",
		"three dashes":             head + "    extra:\n      - - - darwin\n        - linux\n",
		"tab before a scalar item": head + "    extra:\n      -\tdarwin\n",
	} {
		if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
			t.Errorf("pnpm %s: %+v, want read", name, got)
		}
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"line with no colon":        {head + "    engines:\n      node: '>=18'\n      junk\n", 7},
		"top-level line, no colon":  {"lockfileVersion: '9.0'\nsettings:\n  autoInstallPeers: true\n  junk\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n", 4},
		"colon with no key":         {head + "    extra:\n      : a\n", 6},
		"value holding a separator": {head + "    extra: a: 1\n", 5},
		"value starting a sequence": {head + "    extra: - darwin\n", 5},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("pnpm %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A tab before a block collection is part of its indentation, which js-yaml refuses.
	for name, line := range map[string]string{"tab before a mapping": "      -\ta: 1\n",
		"tab before a sequence": "      -\t- darwin\n"} {
		if got := parsePnpm([]byte(head + "    extra:\n" + line)); !got.Malformed || got.ErrorLine != 6 {
			t.Errorf("pnpm %s: %+v, want malformed at line 6", name, got)
		}
	}
	// writeInstallState writes each alias on its dash's line, so a bare dash is not modeled.
	if got := parseYarnState([]byte(state + "  aliases:\n    - \"b\"\n    -\n      \"c\"\n")); !unmodeled(got) || got.ErrorLine != 10 {
		t.Errorf("state bare dash: %+v, want unmodeled at line 10", got)
	}
	for _, line := range []string{"  junk\n", "  : a\n"} {
		if got := parseYarnState([]byte(state + line)); !unmodeled(got) || got.ErrorLine != 8 {
			t.Errorf("state %q: %+v, want unmodeled at line 8", line, got)
		}
	}
	key := "[" + strings.Repeat(`"x]: ", `, yamlFlowKeyTries+1) + `"y"]: b`
	if got := parsePnpm([]byte(head + "    extra:\n      - " + key + "\n")); !got.FormUnmodeled || got.Malformed || got.ErrorLine != 6 {
		t.Errorf("long flow key: %+v, want js_lockfile_form_unmodeled at line 6", got)
	}
}

// TestYAMLLineLeftOfTheRootIsRefused: js-yaml sets the root mapping's column from the document's
// first line, ends the mapping at a line left of it, and refuses any content after it with no
// document marker ("end of the stream or a document separator is expected" in readDocument at
// 4.1.0 and 3.14.1), so a pnpm-lock.yaml or .yarn-state.yml whose first key is indented lists
// nothing, while a pnpm first key at column 0 is read. pnpm never writes an indented root, so its
// first line is the one reported, as is Yarn's.
func TestYAMLLineLeftOfTheRootIsRefused(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	if got := parsePnpm([]byte("  note: hello\n" + pnpm)); !unmodeled(got) || got.ErrorLine != 1 {
		t.Errorf("pnpm indented first key: %+v, want unmodeled at line 1", got)
	}
	if got := parseYarnState([]byte("  note: hello\n" + state)); !unmodeled(got) || got.ErrorLine != 1 {
		t.Errorf("state indented first key: %+v, want unmodeled at line 1", got)
	}
	if got := parsePnpm([]byte(pnpm)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("pnpm first key at column 0: %+v, want read", got)
	}
}

// TestAYarnFileStylePatchSourceIsValidated: FileFetcher and PortalFetcher read a `file:` or
// `portal:` source with parseFileStyleRange, which decodes its selector with decodeURIComponent
// and reads its bindings with querystring.parse, at most 1,000 fields (structUtils.ts at
// @yarnpkg/cli/4.9.2), and for a relative path they fetch the parent locator first (PortalFetcher.ts
// and fileUtils.ts), which MultiFetcher refuses for a protocol no fetcher supports. So a source
// whose selector does not decode or holds a NUL, whose `locator` binding is past the 1,000th field, or whose
// relative path has a parent yarnFetchable does not read leaves patched NULL. The form Yarn writes
// for a folder, `file:../a#../a::hash=…&locator=…`, and an absolute path, whose parent Yarn does not
// fetch, read 1.
func TestAYarnFileStylePatchSourceIsValidated(t *testing.T) {
	for locator, want := range map[string]string{
		"a@patch:a%40file%3A..%2F%25ZZ%3A%3Alocator%3Dapp%2540workspace%253A.#~/a.patch::version=1.0.0": "",
		"a@patch:a%40file%3A..%2Fa%3A%3A" + strings.Repeat("%26", 1000) +
			"locator%3Dapp%2540workspace%253A.#~/a.patch::version=1.0.0": "",
		"a@patch:a%40portal%3A..%2Fa%3A%3Alocator%3Dapp%2540bogus%253A.#~/a.patch::version=1.0.0":                      "",
		"a@patch:a%40file%3A..%2Fa%3A%3Alocator%3Dapp%2540bogus%253A.#~/a.patch::version=1.0.0":                        "",
		"a@patch:a@file%3A../a%2500b%3A%3Alocator%3Dapp%2540workspace%253A.#~/a.patch::version=1.0.0":                  "",
		"a@patch:a@file%3A../a%3A%3Alocator%3Dapp%2540npm%253Anot-a-semver#~/a.patch::version=1.0.0":                   "",
		"a@patch:a@file%3A../a%3A%3Alocator%3Dapp%2540file%253A.%252Fvendor#~/a.patch::version=1.0.0":                  "",
		"a@patch:a@file%3A../a%23../a%3A%3Ahash=abc&locator=app%2540workspace%253A.#~/a.patch::version=1.0.0&hash=def": "1",
		"a@patch:a@portal%3A../a%3A%3Alocator%3Dapp%2540npm%253A1.0.0#~/a.patch::version=1.0.0":                        "1",
		"a@patch:a@file%3A/abs/a%3A%3Alocator%3Dapp%2540bogus%253A.#~/a.patch::version=1.0.0":                          "1",
	} {
		data := "__metadata:\n  version: 8\n\n\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n"
		var got []string
		for _, entry := range parseYarn([]byte(data)).Entries {
			got = append(got, entry.Patched)
		}
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%.100s: patched = %q, want %q", locator, got, want)
		}
	}
}

// TestAColonAfterASequenceDashIsRefused: after a sequence item's dash js-yaml reads a compact
// mapping, and readBlockMapping refuses a `:` with no `? key` before it ("incomplete explicit
// mapping pair" in lib/loader.js at 4.1.0), which no writer emits, so `- : a` and `- :` are not
// modeled in a pnpm lockfile and in .yarn-state.yml, as a `:` at the line's own column is, and
// nothing is listed. `-\t: a` has a tab before the compact mapping, which is malformed.
func TestAColonAfterASequenceDashIsRefused(t *testing.T) {
	tabbed := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n" +
		"    extra:\n      -\t: a\n"
	if result := parsePnpm([]byte(tabbed)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("pnpm tab before a colon: %+v, want malformed at line 6", result)
	}
	for _, line := range []string{"- : a", "- :", "- - : a"} {
		pnpm := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n" +
			"    extra:\n      " + line + "\n  other@2.0.0:\n    resolution: {tarball: https://example.org/other.tgz}\n"
		if result := parsePnpm([]byte(pnpm)); !unmodeled(result) || result.ErrorLine != 6 {
			t.Errorf("pnpm %q: %+v, want unmodeled at line 6", line, result)
		}
		state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n  aliases:\n    " +
			line + "\n\n\"b@npm:1.0.0\":\n  locations:\n    - \"node_modules/b\"\n"
		if result := parseYarnState([]byte(state)); !unmodeled(result) || result.ErrorLine != 8 {
			t.Errorf("yarn state %q: %+v, want unmodeled at line 8", line, result)
		}
	}
}

// TestCompactSequenceNestingSpendsTheNameBudget: each sequence a line opens after its first dash,
// as in `- - - x`, which no writer emits, costs one name from the shared budget, so a line of half
// a million dashes allocates within the parse bound, and past the budget the file reads truncated
// with what it lists, rather than complete.
func TestCompactSequenceNestingSpendsTheNameBudget(t *testing.T) {
	dashes := strings.Repeat("- ", 1<<19) + "x\n"
	pnpm := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {tarball: https://example.org/a.tgz}\n" +
		"    extra:\n      " + dashes
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n  extra:\n    " +
		dashes + "\n\"b@npm:1.0.0\":\n  locations:\n    - \"node_modules/b\"\n"
	for name, test := range map[string]struct {
		parse   func([]byte) parseResult
		data    string
		entries int
	}{
		"pnpm":       {parsePnpm, pnpm, 1},
		"yarn state": {parseYarnState, state, 2},
	} {
		result, allocated := allocatedBy(test.parse, []byte(test.data))
		if result.Malformed || result.FormUnmodeled || !result.Truncated || len(result.Entries) != test.entries {
			t.Errorf("%s: malformed %v, unmodeled %v, truncated %v, %d entries, want truncated with %d",
				name, result.Malformed, result.FormUnmodeled, result.Truncated, len(result.Entries), test.entries)
		}
		if !raceEnabled && allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d MiB, want under 64 MiB", name, allocated>>20)
		}
	}
}

// TestAYarnClassicHeaderKeepsKeysWithinTheCap: a Classic header's descriptors are kept only up to
// the key cap, so one header of millions of short descriptors allocates within the parse bound,
// and the entry is listed with the key limit reported.
func TestAYarnClassicHeaderKeepsKeysWithinTheCap(t *testing.T) {
	const descriptors = 3 << 20
	var data strings.Builder
	data.WriteString("# yarn lockfile v1\n\n\na@^1.0.0")
	for range descriptors - 1 {
		data.WriteString(", a")
	}
	data.WriteString(":\n  version \"1.0.0\"\n")
	result, allocated := allocatedBy(parseYarn, []byte(data.String()))
	if result.Malformed || result.FormUnmodeled || result.KeyLimit != maxYarnClassicKeys || len(result.Entries) != 1 {
		t.Errorf("malformed %v, unmodeled %v, key limit %d, %d entries, want the key cap and one entry",
			result.Malformed, result.FormUnmodeled, result.KeyLimit, len(result.Entries))
	}
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d MiB, want under 64 MiB", allocated>>20)
	}
}

// TestAMidDocumentDashesHashLineIsAKey: js-yaml reads `---` followed by anything as a document's
// first marker only before any content, and elsewhere a separator needs white space or the line's
// end after it (readDocument and testDocumentSeparator in lib/loader.js at 4.1.0), so a later
// `---#foo: bar` is a key and its columns are still followed: a deeper line after it is malformed.
func TestAMidDocumentDashesHashLineIsAKey(t *testing.T) {
	data := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n" +
		"---#foo: bar\n  bad: 1\n"
	if result := parsePnpm([]byte(data)); !unmodeled(result) || result.ErrorLine != 6 {
		t.Errorf("%+v, want unmodeled at line 6", result)
	}
}

// TestAPnpmEntryValueAtAnyColumnIsUnmodeled: js-yaml reads a scalar on the first line under an
// empty packages key as the entry's whole value at any column deeper than the key, which pnpm
// never writes, so at three or six spaces, as at four, it is js_lockfile_form_unmodeled rather
// than an entry listed with no fields.
func TestAPnpmEntryValueAtAnyColumnIsUnmodeled(t *testing.T) {
	for _, indent := range []string{"   ", "      "} {
		data := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + indent + "hello\n" +
			"  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
		if result := parsePnpm([]byte(data)); !result.FormUnmodeled || result.ErrorLine != 4 || len(result.Entries) != 0 {
			t.Errorf("%d spaces: %+v, want unmodeled at line 4", len(indent), result)
		}
	}
}

// TestAPnpmBlockResolutionScalarIsUnmodeled: js-yaml reads a scalar or a sequence on the line
// after `resolution:` as the resolution, as it reads `resolution: hello`, which pnpm accepts and
// never writes, so it is js_lockfile_form_unmodeled like the inline forms, not malformed. Before
// 9.0 an `optional` value that is not a YAML boolean or null, which pnpm tests for truth
// (lockfileToDepGraph.ts at v8.15.9), is js_lockfile_form_unmodeled too.
func TestAPnpmBlockResolutionScalarIsUnmodeled(t *testing.T) {
	head := "packages:\n  /bar/1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"block scalar":         {"lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n      hello\n", 5},
		"block quoted":         {"lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n      'hello'\n", 5},
		"block sequence":       {"lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n      - a\n", 5},
		"quoted optional":      {"lockfileVersion: '6.0'\n" + head + "    optional: 'false'\n", 5},
		"optional with a note": {"lockfileVersion: '6.0'\n" + head + "    optional: true#note\n", 5},
		"optional mapping":     {"lockfileVersion: '6.0'\n" + head + "    optional:\n      a: 1\n", 6},
	} {
		if result := parsePnpm([]byte(test.data)); !result.FormUnmodeled || result.ErrorLine != test.line || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
		}
	}
	// A flow collection that does not close on its line, which js-yaml reads on over the next
	// lines, is not modeled.
	for _, value := range []string{"[", "{tarball: x"} {
		data := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: " + value + "\n"
		if result := parsePnpm([]byte(data)); !unmodeled(result) {
			t.Errorf("resolution: %s: %+v, want unmodeled", value, result)
		}
	}
}

// TestAYarnStateBareLocationItemIsUnmodeled: js-yaml reads a bare `-` in `locations:` with its
// string on the next, deeper line as that string, which Yarn reads and its writer never emits, so
// the file is js_lockfile_form_unmodeled, not malformed. With no deeper line after it, the item is
// null and the file is malformed.
func TestAYarnStateBareLocationItemIsUnmodeled(t *testing.T) {
	data := "__metadata:\n  version: 1\n  nmMode: classic\n\n\"a@npm:1.0.0\":\n  locations:\n    -\n      \"node_modules/a\"\n"
	if result := parseYarnState([]byte(data)); !result.FormUnmodeled || result.ErrorLine != 7 {
		t.Errorf("%+v, want unmodeled at line 7", result)
	}
	// With no deeper line the item is null, which Yarn's path join throws for.
	for _, after := range []string{"", "\n\"b@npm:1.0.0\":\n  locations:\n    - \"node_modules/b\"\n", "    - \"node_modules/c\"\n"} {
		data := "__metadata:\n  version: 1\n  nmMode: classic\n\n\"a@npm:1.0.0\":\n  locations:\n    -\n" + after
		if result := parseYarnState([]byte(data)); !unmodeled(result) || result.ErrorLine != 7 {
			t.Errorf("%q after: %+v, want unmodeled at line 7", after, result)
		}
	}
}

// TestAPnpmResolutionFieldAtAnotherColumnIsUnmodeled: js-yaml reads a block resolution's fields at
// the column of the first, five or seven spaces as well as six, and a field with no value on its
// line, which pnpm never writes, so each is js_lockfile_form_unmodeled with nothing listed, not
// malformed. A sequence under `resolution:` is one whatever its first item holds.
func TestAPnpmResolutionFieldAtAnotherColumnIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution:\n"
	tail := "  left-pad@1.0.0:\n    resolution: {tarball: https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz}\n"
	for name, value := range map[string]string{
		"five spaces":      "     tarball: https://evil.example/bar.tgz\n",
		"seven spaces":     "       tarball: https://evil.example/bar.tgz\n",
		"no value":         "      tarball:\n",
		"item with a pair": "      - a: 1\n",
		"item with a flow": "      - {a: 1}\n",
		"item quoted":      "      - \"a: 1\"\n",
	} {
		if got := parsePnpm([]byte(head + value + tail)); !got.FormUnmodeled || got.ErrorLine != 5 || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line 5", name, got)
		}
	}
	data := "lockfileVersion: '6.0'\npackages:\n  /bar/1.0.0:\n    resolution:\n     integrity: " + integrityA + "\n"
	if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.ErrorLine != 5 {
		t.Errorf("6.0 at five spaces: %+v, want unmodeled at line 5", got)
	}
}

// TestAPnpmEntryAtAnotherColumnIsUnmodeled: js-yaml reads the first line under a packages key at
// three or more than four spaces as the start of the entry's value, fields or a sequence, which
// pnpm never writes, so the file is js_lockfile_form_unmodeled rather than listed with fields
// left unread. A line js-yaml refuses there stays malformed.
func TestAPnpmEntryAtAnotherColumnIsUnmodeled(t *testing.T) {
	for name, value := range map[string]string{
		"fields at six":      "      resolution: {tarball: https://evil.example/foo.tgz}\n",
		"fields at three":    "   resolution: {tarball: https://evil.example/foo.tgz}\n",
		"sequence of a pair": "      - a: 1\n",
		"sequence of a flow": "      - {a: 1}\n",
	} {
		data := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + value
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || got.ErrorLine != 4 || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line 4", name, got)
		}
	}
	for _, value := range []string{"      %foo\n", "      ,a: 1\n", "      `a\n"} {
		data := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + value
		if got := parsePnpm([]byte(data)); !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf("%q: %+v, want unmodeled at line 4", value, got)
		}
	}
}

// TestAPnpmDocumentStartDashesAreUnmodeled: pnpm 11 hands js-yaml each of its two documents apart,
// and at a document's start js-yaml reads `---` as the marker whatever follows it (readDocument at
// 4.1.0), so `---#note` or `---a: 1` there, and `---a: 1` at the file's start, are
// js_lockfile_form_unmodeled with nothing listed, not malformed or a key.
func TestAPnpmDocumentStartDashesAreUnmodeled(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\n---\n"
	main := "lockfileVersion: '9.0'\npackages:\n  bar@1.0.0:\n    resolution: {tarball: https://example.org/bar.tgz}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"second document comment": {setup + "---#note\n" + main, 4},
		"second document content": {setup + "---a: 1\n" + main, 4},
		"first document comment":  {"---\n---#note\n" + main + "---\n" + main, 2},
		"file start content":      {"---a: 1\n" + main, 1},
	} {
		if got := parsePnpm([]byte(test.data)); !got.FormUnmodeled || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// `---#note` at the file's start is still the marker and a comment.
	if got := parsePnpm([]byte("---#note\n" + main)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 || got.CommentLines != 1 {
		t.Errorf("file start comment: %+v, want bar listed with one comment", got)
	}
}

// TestAPnpmNullSnapshotIsUnmodeled: pnpm 9 and 10 copy each snapshot with Object.assign, which
// throws for a null one (convertToLockfileObject at v9.15.9 and v10.33.0), and pnpm 11 reads it
// as no fields, so a snapshot key with no value, `~` or `null` is js_lockfile_form_unmodeled with
// nothing listed rather than an empty snapshot. `{}` and a block of fields are still read.
func TestAPnpmNullSnapshotIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  demo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"snapshots:\n"
	for name, test := range map[string]struct {
		snapshots string
		line      int
	}{
		"bare at the end":         {"  demo@1.0.0(patch_hash=abc):\n", 6},
		"bare before another key": {"  demo@1.0.0(patch_hash=abc):\n  demo@1.0.0: {}\n", 6},
		"bare before a section":   {"  demo@1.0.0(patch_hash=abc):\nimporters: {}\n", 6},
		"tilde":                   {"  demo@1.0.0(patch_hash=abc): ~\n", 6},
		"null":                    {"  demo@1.0.0(patch_hash=abc): null\n", 6},
		"explicit key bare":       {"  ? demo@1.0.0(patch_hash=abc)\n  :\n", 6},
		"explicit key null":       {"  ? demo@1.0.0(patch_hash=abc)\n  : null\n", 7},
	} {
		if got := parsePnpm([]byte(head + test.snapshots)); !got.FormUnmodeled || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	for name, snapshots := range map[string]string{
		"empty flow": "  demo@1.0.0(patch_hash=abc): {}\n",
		"block":      "  demo@1.0.0(patch_hash=abc):\n    dependencies:\n      b: 1.0.0\n",
	} {
		if got := parsePnpm([]byte(head + snapshots)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want demo listed", name, got)
		}
	}
}

// TestAYarnStateNullItemBeforeARepeatedLocationsIsUnmodeled: parseSyml keeps the last of a repeated
// `locations` key, so a list with a null item that a later `locations` key in the same entry
// replaces is one Yarn reads, and the file is js_lockfile_form_unmodeled at the second key, as
// any repeated `locations` key is, not malformed at the null item.
func TestAYarnStateNullItemBeforeARepeatedLocationsIsUnmodeled(t *testing.T) {
	head := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    -\n"
	for name, test := range map[string]struct {
		rest string
		line int
	}{
		"right after":       {"  locations:\n    - \"node_modules/a\"\n", 7},
		"after an item":     {"    - \"node_modules/b\"\n  locations:\n    - \"node_modules/a\"\n", 8},
		"after other field": {"  aliases:\n    - \"x\"\n  locations:\n    - \"node_modules/a\"\n", 9},
	} {
		if got := parseYarnState([]byte(head + test.rest)); !got.FormUnmodeled || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A null item the entry keeps to its end is malformed at the item.
	if got := parseYarnState([]byte(head + "  aliases:\n    - \"x\"\n\"b@npm:1.0.0\":\n  locations:\n    - \"node_modules/b\"\n")); !unmodeled(got) || got.ErrorLine != 6 {
		t.Errorf("kept: %+v, want unmodeled at line 6", got)
	}
}

// TestAYarnClassicEscapedKeysAllocateWithinTheBound: a Classic header or block key line at the size
// cap made of millions of short escaped descriptors is checked without decoding the descriptors
// it does not keep, so the parse stays within maxParseAllocation.
func TestAYarnClassicEscapedKeysAllocateWithinTheBound(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	for name, test := range map[string]struct{ prefix, suffix string }{
		"header":    {"# yarn lockfile v1\n\n\n", ":\n  version \"1.0.0\"\n"},
		"block key": {"# yarn lockfile v1\n\n\na@^1.0.0:\n  version \"1.0.0\"\n  ", ":\n    a b\n"},
	} {
		data := lockfileAtTheCap(test.prefix, ", ", test.suffix, func(int) string { return `"\n"` })
		result, allocated := allocatedBy(parseYarn, data)
		if result.Malformed || allocated > maxParseAllocation {
			t.Errorf("%s: malformed %v, unmodeled %v, allocated %d MiB, want under 64 MiB", name,
				result.Malformed, result.FormUnmodeled, allocated>>20)
		}
	}
}

// TestAnNPMPatchInARegularLockfileIsUnknown: npm 12 writes a regular lockfile with a patch record
// at version 4 so that older clients refuse it, but npm 11 reads any version (Shrinkwrap.load in
// arborist's shrinkwrap.js at v11.6.4 has no version check) and never applies a patch, so `npm ci`
// with it installs the unpatched tarball from that file and leaves it as it is. A record in a
// regular lockfile at any version is not known applied and reads patched NULL. Nor is one in the
// hidden lockfile, which `npm install --package-lock-only` saves from the ideal tree, records
// included, over an existing node_modules without extracting or patching anything (reify and
// #reifyPackages in reify.js at v12.2.3). npm 12 writes a regular lockfile with a record only at
// version 4 and writes no falsy record, so any other is not modeled.
func TestAnNPMPatchInARegularLockfileIsUnknown(t *testing.T) {
	record := `{"integrity": "` + integrityA + `", "path": "p.patch"}`
	file := func(version, patched string) []byte {
		return []byte(`{"lockfileVersion": ` + version + `, "packages": {"node_modules/a": {"version": "1.0.0", "patched": ` + patched + `}}}`)
	}
	for name, test := range map[string]struct {
		result parseResult
		want   string
	}{
		"regular 4": {parseNPM(file("4", record)), ""},
		"hidden 3":  {parseNPMHidden(file("3", record)), ""},
	} {
		if got := patchedColumn(test.result); !reflect.DeepEqual(got, []string{test.want}) {
			t.Errorf("%s: patched = %q, want %q", name, got, test.want)
		}
	}
	for name, result := range map[string]parseResult{
		"regular 2":       parseNPM(file("2", record)),
		"regular 3":       parseNPM(file("3", record)),
		"hidden 2":        parseNPMHidden(file("2", record)),
		"hidden 3 false":  parseNPMHidden(file("3", "false")),
		"regular 4 false": parseNPM(file("4", "false")),
	} {
		if !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", name, result)
		}
	}
}

// TestABerryHeaderThatEndsWithASpace: Yarn keeps a range as package.json writes it, and
// stringifySyml quotes a key that ends with a space, so `"a@npm:^1 "` is an entry of its own beside
// `"a@npm:^1"`, and a workspace that declares `^1 ` makes it direct, also where the descriptor is
// not the last of its header. Trimming the header would make the two one key and drop the first.
func TestABerryHeaderThatEndsWithASpace(t *testing.T) {
	workspace := "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    a: \"npm:^1 \"\n  languageName: unknown\n  linkType: soft\n\n"
	head := "__metadata:\n  version: 8\n\n"
	first := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  languageName: node\n  linkType: hard\n\n"
	entry := "  version: 1.1.0\n  resolution: \"a@npm:1.1.0\"\n  languageName: node\n  linkType: hard\n\n"
	for name, test := range map[string]struct {
		data string
		want map[string]string
	}{
		"beside the range without it": {head + first + "\"a@npm:^1 \":\n" + entry + workspace,
			map[string]string{"1.0.0": relationshipIndirect, "1.1.0": relationshipDirectRoot}},
		"before a comma": {head + "\"a@npm:^1 , a@npm:^1.1\":\n" + entry + workspace,
			map[string]string{"1.1.0": relationshipDirectRoot}},
		"a tab": {head + "\"a@npm:^1\\t\":\n" + entry + strings.Replace(workspace, "^1 ", "^1\\t", 1),
			map[string]string{"1.1.0": relationshipDirectRoot}},
	} {
		got := parseYarn([]byte(test.data))
		if unmodeled(got) || got.Malformed || len(got.Entries) != len(test.want) {
			t.Errorf("%s: %+v, want %v", name, got, test.want)
			continue
		}
		for _, row := range got.Entries {
			if row.Relationship != test.want[row.Version] {
				t.Errorf("%s: %s is %q, want %q", name, row.Version, row.Relationship, test.want[row.Version])
			}
		}
	}
}

// TestAClassicNameThatIsAnAlias: Yarn 1.0 to 1.22.21 set the name of a manifest an alias shares
// with the package's own name to the alias, and write it as the entry's `name`, so the row is
// named for the package the alias resolves to. A `name` that is no alias of the entry is the row's name.
func TestAClassicNameThatIsAnAlias(t *testing.T) {
	entry := func(header, name string) string {
		return "# yarn lockfile v1\n\n\n" + header + ":\n  name " + name + "\n  version \"4.2.3\"\n" +
			"  resolved \"https://registry.yarnpkg.com/x/-/x-4.2.3.tgz#269c7117d27b05ad2e536830a8ec895ef9c6d010\"\n"
	}
	for header, test := range map[string]struct{ name, want string }{
		`"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0`: {"string-width-cjs", "string-width"},
		`string-width@^4.1.0, "z-width@npm:string-width@^4.2.0"`:          {"z-width", "string-width"},
		`"s@npm:@scope/s@^4.0.0", "@scope/s@^4.1.0"`:                      {"s", "@scope/s"},
		`"a-lodash@npm:lodash", lodash@^4.17.21`:                          {"a-lodash", "lodash"},
		`"a-lodash@yarn:lodash@^4.17.21", lodash@^4.17.21`:                {"a-lodash", "lodash"},
		`"foo@https://example.com/x-4.2.3.tgz"`:                           {"bar", "bar"},
	} {
		got := parseYarn([]byte(entry(header, test.name)))
		if len(got.Entries) != 1 || got.Entries[0].Name != test.want {
			t.Errorf("%s: %+v, want one row named %s", header, got, test.want)
		}
	}
}

// TestAClassicAliasWithNoRangeOrTheYarnPrefix: Yarn 1 reads an alias as `npm:` or `yarn:`, a name
// and an optional range (registry-resolver.js at v1.22.22), and keys the entry by the range as
// package.json writes it, so each names the package after the prefix.
func TestAClassicAliasWithNoRangeOrTheYarnPrefix(t *testing.T) {
	for spec, want := range map[string]string{
		"npm:lodash":                "lodash",
		"npm:@babel/core":           "@babel/core",
		"npm:lodash@^4.2.0":         "lodash",
		"npm:lodash@latest":         "lodash",
		"npm:lodash@":               "lodash",
		"yarn:lodash":               "lodash",
		"yarn:@babel/core":          "@babel/core",
		"yarn:lodash@^4.2.0":        "lodash",
		"yarn:@babel/core@^4.2.0":   "@babel/core",
		"^4.2.0":                    "my-alias",
		"file:lodash":               "my-alias",
		"npmx:lodash":               "my-alias",
		"npm:":                      "my-alias",
		"https://example.com/x.tgz": "my-alias",
	} {
		header := "my-alias@" + spec
		if strings.Contains(spec, ":") {
			header = `"` + header + `"`
		}
		got := parseYarn([]byte("# yarn lockfile v1\n\n\n" + header + ":\n  version \"4.2.3\"\n" +
			"  resolved \"https://registry.yarnpkg.com/x/-/x-4.2.3.tgz#269c7117d27b05ad2e536830a8ec895ef9c6d010\"\n"))
		if len(got.Entries) != 1 || got.Entries[0].Name != want || got.Dropped != 0 {
			t.Errorf("%s: %+v, want one row named %s", spec, got, want)
		}
	}
	// A registry entry always has a semantic version, so one with none is counted.
	got := parseYarn([]byte("# yarn lockfile v1\n\n\n\"my-alias@yarn:lodash\":\n  version \"\"\n"))
	if len(got.Entries) != 0 || got.Dropped != 1 {
		t.Errorf("no version: %+v, want one dropped", got)
	}
}

// TestAClassicRangeThatReusesAnAlias: getHighestRangeVersionMatch (package-resolver.js at v1.22.22)
// gives a range of a name the version an alias of that name resolved to, so both are in one header
// with the range first and no `name` field, and the package is the alias's. The first header is
// from the yarn.lock of Crissium/SilverDict.
func TestAClassicRangeThatReusesAnAlias(t *testing.T) {
	for header, want := range map[string]string{
		`rollup@^4.13.0, "rollup@npm:@rollup/wasm-node"`:         "@rollup/wasm-node",
		`rollup@^4.13.0, "rollup@npm:@rollup/wasm-node@^4.13.0"`: "@rollup/wasm-node",
		`sass@^1.0.0, "sass@yarn:sass-embedded"`:                 "sass-embedded",
		`rollup@^4.13.0, "rollup@npm:rollup"`:                    "rollup",
		`rollup@^4.13.0, "z-rollup@npm:rollup@^4.0.0"`:           "rollup",
		`"a-rollup@npm:rollup@^4.0.0", rollup@^4.13.0`:           "rollup",
	} {
		got := parseYarn([]byte("# yarn lockfile v1\n\n\n" + header + ":\n  version \"4.20.0\"\n" +
			"  resolved \"https://registry.yarnpkg.com/x/-/x-4.20.0.tgz#9888871da218e2b52a48398aab421a7bb1bf2d4a\"\n"))
		if len(got.Entries) != 1 || got.Entries[0].Name != want {
			t.Errorf("%s: %+v, want one row named %s", header, got, want)
		}
	}
}

// TestAnAliasWithNoRangeIsListedByItsPackage: every other format records the package an alias with no
// range resolved to, so `"my-lodash": "npm:lodash"` is lodash in each.
func TestAnAliasWithNoRangeIsListedByItsPackage(t *testing.T) {
	integrity := "resolution: {integrity: " + integrityA + "}"
	npm := `"my-lodash": {"name": "lodash", "version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "` + integrityA + `"}`
	for name, test := range map[string]struct {
		parse        func([]byte) parseResult
		data         string
		relationship string
	}{
		"npm 1":      {parseNPM, `{"name": "p", "lockfileVersion": 1, "requires": true, "dependencies": {"my-lodash": {"version": "npm:lodash@4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "` + integrityA + `"}}}`, ""},
		"npm 3":      {parseNPM, `{"name": "p", "lockfileVersion": 3, "requires": true, "packages": {"": {"dependencies": {"my-lodash": "npm:lodash"}}, "node_modules/` + npm[1:] + `}}`, relationshipDirectRoot},
		"npm hidden": {parseNPMHidden, `{"name": "p", "lockfileVersion": 3, "requires": true, "packages": {"node_modules/` + npm[1:] + `}}`, ""},
		"pnpm 5.4":   {parsePnpm, "lockfileVersion: 5.4\n\nspecifiers:\n  my-lodash: npm:lodash\n\ndependencies:\n  my-lodash: /lodash/4.17.21\n\npackages:\n\n  /lodash/4.17.21:\n    " + integrity + "\n    dev: false\n", relationshipDirectRoot},
		"pnpm 6.0":   {parsePnpm, "lockfileVersion: '6.0'\n\ndependencies:\n  my-lodash:\n    specifier: npm:lodash\n    version: /lodash@4.17.21\n\npackages:\n\n  /lodash@4.17.21:\n    " + integrity + "\n    dev: false\n", relationshipDirectRoot},
		"pnpm 9.0":   {parsePnpm, "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      my-lodash:\n        specifier: npm:lodash\n        version: lodash@4.17.21\n\npackages:\n\n  lodash@4.17.21:\n    " + integrity + "\n\nsnapshots:\n\n  lodash@4.17.21: {}\n", relationshipDirectRoot},
		"Berry":      {parseYarn, "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  dependencies:\n    my-lodash: \"npm:lodash@latest\"\n  languageName: unknown\n  linkType: soft\n\n\"my-lodash@npm:lodash@latest\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n  languageName: node\n  linkType: hard\n", relationshipDirectRoot},
		"Bun": {parseBun, `{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "p", "dependencies": {"my-lodash": "npm:lodash"}}},
  "packages": {"my-lodash": ["lodash@4.17.21", "", {}, "` + integrityA + `"]}
}`, relationshipDirectRoot},
	} {
		got := test.parse([]byte(test.data))
		if len(got.Entries) != 1 || got.Entries[0].Name != "lodash" || got.Entries[0].Relationship != test.relationship || got.Dropped != 0 {
			t.Errorf("%s: %+v, want lodash, %q", name, got, test.relationship)
		}
	}
}

// TestABerryPaddedQuotedHeaderIsUnmodeled: no package name starts with a space or a tab, so Yarn
// never writes a header that does, and it is js_lockfile_form_unmodeled at its line.
func TestABerryPaddedQuotedHeaderIsUnmodeled(t *testing.T) {
	head := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n"
	entry := "  version: 1.1.0\n  resolution: \"a@npm:1.1.0\"\n"
	for name, test := range map[string]struct {
		header string
		line   int
	}{
		"leading space":    {"\" a@npm:^1\":\n", 8},
		"escaped tab":      {"\"\\ta@npm:^1\":\n", 8},
		"single quoted":    {"' a@npm:^1':\n", 8},
		"explicit leading": {"? \" a@npm:^1\"\n:\n", 8},
	} {
		if got := parseYarn([]byte(head + test.header + entry)); !got.FormUnmodeled || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A repeat of the same decoded key is still one key, the last kept.
	if got := parseYarn([]byte(head + "'a@npm:^1':\n" + entry)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
		t.Errorf("repeat: %+v, want one entry", got)
	}
}

// TestAPnpmDocumentStartWithContentIsUnmodeled: at a document's start js-yaml reads `---` as the
// marker whatever follows it, spaces and tabs included, and the rest of the line as content
// (readDocument at 4.1.0), which pnpm never writes, so the file is js_lockfile_form_unmodeled at
// that line, not malformed, in a single document and at the start of pnpm 11's second one.
func TestAPnpmDocumentStartWithContentIsUnmodeled(t *testing.T) {
	block := "--- lockfileVersion: '9.0'\n    packages:\n      bar@1.0.0:\n        resolution: {tarball: https://example.org/bar.tgz}\n"
	flow := "--- {lockfileVersion: '9.0', packages: {'bar@1.0.0': {resolution: {tarball: 'https://example.org/bar.tgz'}}}}\n"
	tab := "---\t{lockfileVersion: '9.0', packages: {'bar@1.0.0': {resolution: {tarball: 'https://example.org/bar.tgz'}}}}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"block":                 {block, 1},
		"flow":                  {flow, 1},
		"tab":                   {tab, 1},
		"second document block": {"---\nlockfileVersion: '9.0'\n---\n" + block, 4},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestAPnpmEntryAtThreeSpacesReadsNoFieldsBelow: an entry whose first field is at three spaces
// has its lines nested by that column, so a line at four spaces is a value of a field above it,
// not a field of the entry, and a scalar there or two nested mappings sharing a field name are no
// refusal: the file is js_lockfile_form_unmodeled at the first line, as js-yaml reads it.
func TestAPnpmEntryAtThreeSpacesReadsNoFieldsBelow(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n   resolution: {tarball: https://example.org/foo.tgz}\n"
	for name, rest := range map[string]string{
		"a scalar at four":           "   extra:\n    hello\n",
		"nested mappings share name": "   a:\n    name: x\n   b:\n    name: y\n",
		"nested resolutions":         "   a:\n    resolution: {}\n   b:\n    resolution: {}\n",
	} {
		if got := parsePnpm([]byte(head + rest)); !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf("%s: %+v, want unmodeled at line 4", name, got)
		}
	}
	// A line js-yaml refuses wherever it is leaves the file not modeled at the entry.
	if got := parsePnpm([]byte(head + "   extra:\n    ,x\n")); !unmodeled(got) || got.ErrorLine != 4 {
		t.Errorf("a comma-led line: %+v, want unmodeled at line 4", got)
	}
}

// TestAPnpmBlockResolutionFieldOutsideTheModelIsUnmodeled: pnpm writes each block resolution
// field with a plain or quoted scalar value, and js-yaml reads a flow collection there, and `-,`
// or `?[` as a plain scalar in a block mapping (readPlainScalar refuses `-` and `?` before a flow
// indicator only inside a flow collection), so each is js_lockfile_form_unmodeled, while a value
// that starts with a character no node starts with stays malformed.
func TestAPnpmBlockResolutionFieldOutsideTheModelIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution:\n      tarball: https://example.org/foo.tgz\n"
	for _, line := range []string{"extra: {a: 1}", "extra: []", "extra: -,", "extra: ?[", "-,: 1", "?[: 1"} {
		if got := parsePnpm([]byte(head + "      " + line + "\n")); !unmodeled(got) || got.ErrorLine != 6 {
			t.Errorf("%q: %+v, want unmodeled at line 6", line, got)
		}
	}
	for _, line := range []string{"extra: ,a", "extra: @a", ",a: 1"} {
		if got := parsePnpm([]byte(head + "      " + line + "\n")); !unmodeled(got) || got.ErrorLine != 6 {
			t.Errorf("%q: %+v, want unmodeled at line 6", line, got)
		}
	}
}

// TestAPnpmScalarSnapshotIsUnmodeled: pnpm writes a snapshot as `{}` on its key's line or as
// fields at four spaces, and js-yaml reads `.inf`, `.nan`, a number or a string there, which pnpm
// 9 and 10 copy with Object.assign without throwing (convertToLockfileObject at v9.15.9 and
// v10.33.0), so a scalar snapshot, on its key's line, after an explicit key's `:` or as the first
// line below the key, and fields at another column, are js_lockfile_form_unmodeled rather than a
// package listed as complete.
func TestAPnpmScalarSnapshotIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\nsnapshots:\n"
	for name, test := range map[string]struct {
		snapshots string
		line      int
	}{
		".inf":                {"  a@1.0.0: .inf\n", 6},
		".nan":                {"  a@1.0.0: .nan\n", 6},
		"+.inf":               {"  a@1.0.0: +.inf\n", 6},
		"a number":            {"  a@1.0.0: 1\n", 6},
		"a quoted string":     {"  a@1.0.0: 'x'\n", 6},
		"a flow sequence":     {"  a@1.0.0: [a]\n", 6},
		"explicit .inf":       {"  ? a@1.0.0\n  : .inf\n", 7},
		"a scalar below":      {"  a@1.0.0:\n    .inf\n", 7},
		"a sequence below":    {"  a@1.0.0:\n    - a\n", 7},
		"fields at three":     {"  a@1.0.0:\n   optional: true\n", 7},
		"fields at six":       {"  a@1.0.0:\n      optional: true\n", 7},
		"pnpm 11 .inf":        {"  a@1.0.0: .inf\n", 6},
		"explicit then below": {"  ? a@1.0.0\n  :\n    .inf\n", 8},
		// pnpm writes a flow snapshot only as `{}`, and one with a nested collection is not read
		// in full.
		"flow with fields":         {"  a@1.0.0: {optional: true}\n", 6},
		"flow repeated field":      {"  a@1.0.0: {dependencies: {}, dependencies: {}}\n", 6},
		"flow repeated dependency": {"  a@1.0.0: {dependencies: {b: 1.0.0, b: 2.0.0}}\n", 6},
	} {
		data := head + test.snapshots
		if strings.Contains(name, "pnpm 11") {
			data = "---\nlockfileVersion: '9.0'\n---\n" + data
			test.line += 3
		}
		if got := parsePnpm([]byte(data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// js-yaml refuses a key repeated in a flow mapping (storeMappingPair from readFlowCollection
	// at 4.1.0), which flowMap checks, so the file is malformed.
	if got := parsePnpm([]byte(head + "  a@1.0.0: {optional: true, optional: false}\n")); !got.Malformed ||
		got.ErrorLine != 6 {
		t.Errorf("flow repeated optional: %+v, want malformed at line 6", got)
	}
	for name, snapshots := range map[string]string{
		"empty flow":        "  a@1.0.0: {}\n",
		"block":             "  a@1.0.0:\n    dependencies:\n      b: 1.0.0\n",
		"explicit flow":     "  ? a@1.0.0\n  : {}\n",
		"explicit compact":  "  ? a@1.0.0\n  : optional: true\n",
		"explicit then key": "  ? a@1.0.0\n  :\n    optional: true\n",
	} {
		if got := parsePnpm([]byte(head + snapshots)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want a listed", name, got)
		}
	}
}

// TestFormsOutsideTheModelAreUnmodeledNotMalformed: in pnpm-lock.yaml and .yarn-state.yml,
// malformed is kept for a tab in indentation, a bad escape and a repeated key in a mapping the
// scanner reads, and every other form outside the model is js_lockfile_form_unmodeled, as js-yaml
// 4.1.0 reads each of these: an empty item before a dedented dash (readBlockSequence appends the
// item before it checks the next line's indentation), a flow key whose `:` comes right before a
// flow indicator, an explicit `? ` key in a flow collection, `%YAML` and `---` and `...` markers,
// minified JSON, a location item that is no string, and a broken entry whose locator a later
// entry repeats, which Yarn's parseSyml replaces.
func TestFormsOutsideTheModelAreUnmodeledNotMalformed(t *testing.T) {
	entry := "  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"empty item, dedented dash": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n" +
			"    resolution: {tarball: https://example.org/a.tgz}\n    extra:\n      -\n     - x\n" +
			"snapshots:\n  a@1.0.0: {}\n", 7},
		"flow key before [": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + ", extra:[1]}\n", 4},
		"flow key before {": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + ", extra:{b: 1}}\n", 4},
		"explicit flow key":        {"lockfileVersion: '9.0'\npackages:\n" + entry + "    extra: {? [a]: 1}\n", 5},
		"explicit quoted flow key": {"lockfileVersion: '9.0'\npackages:\n" + entry + "    extra: {? \"a]\": 1}\n", 5},
		"%YAML directive":          {"%YAML 1.2\n---\nlockfileVersion: '9.0'\npackages:\n" + entry, 1},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("pnpm %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"leading ---":       {"---\n" + state, 1},
		"leading --- #note": {"--- # note\n" + state, 1},
		"trailing ...":      {state + "...\n", 7},
		"minified JSON":     {`{"__metadata":{"version":"1"},"a@npm:1.0.0":{"locations":["node_modules/a"]}}` + "\n", 1},
		"%YAML directive":   {"%YAML 1.2\n---\n" + state, 1},
		"flow item":         {strings.Replace(state, `- "node_modules/a"`, "- [node_modules/a]", 1), 6},
		"broken entry, then its locator": {"__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  extra: 1\n\n" +
			"\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n", 4},
		"flow item, then its locator": {strings.Replace(state, `- "node_modules/a"`, "- [node_modules/a]", 1) +
			"\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n", 6},
	} {
		if got := parseYarnState([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf(".yarn-state.yml %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestAPnpmSectionFormOutsideTheModelIsUnmodeled: js-yaml and pnpm read entries the scanner does
// not, a flow mapping as an entry's or a section's value, a section's keys or an importer's maps
// at another column than pnpm writes, and a scalar under `snapshots:` in pnpm 11's two documents,
// so each makes the file js_lockfile_form_unmodeled rather than one listed as complete without
// those entries.
func TestAPnpmSectionFormOutsideTheModelIsUnmodeled(t *testing.T) {
	entry := "  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	importer := "importers:\n  .:\n    dependencies:\n      b:\n        specifier: ^1\n        version: 1.0.0\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"flow entry": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {resolution: {tarball: https://evil.example/a.tgz}}\n" +
			entry, 3},
		"entry at one space": {"lockfileVersion: '9.0'\npackages:\n a@1.0.0:\n   resolution: {integrity: " +
			integrityA + "}\n", 3},
		"entry at three spaces": {"lockfileVersion: '9.0'\npackages:\n   a@1.0.0:\n     resolution: {integrity: " +
			integrityA + "}\n", 3},
		"flow packages": {"lockfileVersion: '9.0'\npackages: {a@1.0.0: {resolution: {integrity: " + integrityA +
			"}}}\n", 2},
		"flow snapshots": {"lockfileVersion: '9.0'\npackages:\n" + entry + "snapshots: {b@1.0.0: {}}\n", 5},
		"pnpm 11 scalar snapshots": {"---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\n" +
			"---\nlockfileVersion: '9.0'\npackages:\n" + entry + "snapshots:\n  hello\n", 12},
		"importer maps at three": {"lockfileVersion: '9.0'\nimporters:\n  .:\n   dependencies:\n" +
			"      b:\n        specifier: ^1\n        version: 1.0.0\npackages:\n" + entry, 4},
		"dependency at seven": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"       b:\n         specifier: ^1\n         version: 1.0.0\npackages:\n" + entry, 5},
		"flow dependency map": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {b: {specifier: ^1, version: 1.0.0}}\n" +
			"packages:\n" + entry, 4},
		"flow dependency": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      b: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n" + entry, 5},
		"flow importers":  {"lockfileVersion: '9.0'\nimporters: {.: {dependencies: {b: 1.0.0}}}\npackages:\n" + entry, 2},
		"scalar importer": {"lockfileVersion: '9.0'\nimporters:\n  hello\npackages:\n" + entry, 3},
		"version 5 flow map": {"lockfileVersion: 5.4\ndependencies: {b: 1.0.0}\npackages:\n  /b/1.0.0:\n" +
			"    resolution: {integrity: " + integrityB + "}\n", 2},
		"version 5 map at three": {"lockfileVersion: 5.4\ndependencies:\n   b: 1.0.0\npackages:\n  /b/1.0.0:\n" +
			"    resolution: {integrity: " + integrityB + "}\n", 3},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// The forms pnpm writes are read: `{}` section values, a null `packages:` and an empty
	// importer.
	for name, data := range map[string]string{
		"empty packages":  "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n",
		"null packages":   "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: ~\n",
		"empty importer":  "lockfileVersion: '9.0'\n" + importer + "  sub: {}\npackages:\n" + entry,
		"empty entry key": "lockfileVersion: '9.0'\npackages:\n" + entry + "  c@1.0.0: {}\n",
	} {
		if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || got.Undecided {
			t.Errorf("%s: %+v, want read", name, got)
		}
	}
}

// TestAPnpmSetupSnapshotFormOutsideTheModelIsUnmodeled: pnpm 11 walks the setup document's
// snapshots to give each package a setup dependency reaches its dependency type
// (installConfigDeps.ts at v11.29.0), and js-yaml reads a flow mapping on a snapshot's line, a
// dependency map at another column than six, a sequence there and a dependency's version on the
// next line, none of which pnpm writes or the scanner reads, so each makes the file
// js_lockfile_form_unmodeled rather than one listed as complete with the type missing.
func TestAPnpmSetupSnapshotFormOutsideTheModelIsUnmodeled(t *testing.T) {
	setup := func(snapshot string) string {
		return "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
			"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
			"packages:\n  cfg@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
			"  dep@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n" +
			"snapshots:\n" + snapshot + "  dep@1.0.0: {}\n---\nlockfileVersion: '9.0'\n"
	}
	for name, test := range map[string]struct {
		snapshot string
		line     int
	}{
		"flow snapshot":          {"  cfg@1.0.0: {dependencies: {dep: 1.0.0}}\n", 15},
		"flow optional snapshot": {"  cfg@1.0.0: {optionalDependencies: {dep: 1.0.0}}\n", 15},
		"dependency at five":     {"  cfg@1.0.0:\n    dependencies:\n     dep: 1.0.0\n", 17},
		"dependency at seven":    {"  cfg@1.0.0:\n    dependencies:\n       dep: 1.0.0\n", 17},
		"dependency sequence":    {"  cfg@1.0.0:\n    dependencies:\n      - dep\n", 17},
		"next-line version":      {"  cfg@1.0.0:\n    dependencies:\n      dep:\n        1.0.0\n", 17},
	} {
		if got := parsePnpm([]byte(setup(test.snapshot))); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// The forms pnpm writes are read, and the dependency takes the setup type.
	for name, snapshot := range map[string]string{
		"block":       "  cfg@1.0.0:\n    dependencies:\n      dep: 1.0.0\n",
		"empty flow":  "  cfg@1.0.0: {}\n",
		"empty value": "  cfg@1.0.0:\n    dependencies: {}\n",
	} {
		got := parsePnpm([]byte(setup(snapshot)))
		if got.Malformed || got.FormUnmodeled || got.Undecided || len(got.Entries) != 2 {
			t.Errorf("%s: %+v, want read", name, got)
		}
	}
}

// TestAPnpmImporterFormOutsideTheModelIsUnmodeled: js-yaml reads a version or a dependency's value
// from the next line, a mapping nested under a dependency's field, and an importer keyed by an
// empty string, none of which pnpm writes, so each makes the file js_lockfile_form_unmodeled
// rather than one listed as complete without the declaration or with another's.
func TestAPnpmImporterFormOutsideTheModelIsUnmodeled(t *testing.T) {
	packages := "packages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"  a@2.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"next-line version": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
			"        specifier: ^1.0.0\n        version:\n          1.0.0\n" + packages, 7},
		"next-line dependency value": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
			"        1.0.0\n" + packages, 6},
		"version 5 next-line value": {"lockfileVersion: 5.4\ndependencies:\n  a:\n    1.0.0\npackages:\n" +
			"  /a/1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 4},
		"empty importer key": {"lockfileVersion: '9.0'\nimporters:\n  '':\n    dependencies: {}\n" +
			"    dependencies: {}\n" + packages, 3},
		"nested version, then the dependency's": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"      a:\n        other:\n          version: 1.0.0\n        version: 2.0.0\n" + packages, 7},
		"nested version alone": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"      a:\n        other:\n          version: 1.0.0\n        specifier: ^2.0.0\n" + packages, 5},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestAPnpmPatchSelectorFieldOffColumnIsUnmodeled: pnpm writes a patch selector's `hash` and
// `path` at four spaces with their values on their lines, and js-yaml reads a selector's fields at
// the column of the first and refuses a key repeated among them, so fields at another column, or
// any line deeper than four spaces, make the file js_lockfile_form_unmodeled rather than one
// listed as complete that pnpm may refuse.
func TestAPnpmPatchSelectorFieldOffColumnIsUnmodeled(t *testing.T) {
	packages := "packages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		selector string
		line     int
	}{
		"repeated field at three": {"  a@1.0.0:\n   hash: abc\n   hash: def\n", 4},
		"fields at five":          {"  a@1.0.0:\n     hash: abc\n     path: patches/a.patch\n", 4},
		"fields at six":           {"  a@1.0.0:\n      hash: abc\n      path: patches/a.patch\n", 4},
		"next-line hash":          {"  a@1.0.0:\n    hash:\n      abc\n    path: patches/a.patch\n", 5},
		"nested repeat":           {"  a@1.0.0:\n    hash:\n      x: 1\n      x: 2\n    path: patches/a.patch\n", 5},
	} {
		data := "lockfileVersion: '9.0'\npatchedDependencies:\n" + test.selector + packages
		if got := parsePnpm([]byte(data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	data := "lockfileVersion: '9.0'\npatchedDependencies:\n  a@1.0.0:\n    hash: abc\n" +
		"    path: patches/a.patch\n" + packages
	if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("the form pnpm writes: %+v, want read", got)
	}
}

// TestAPnpmEntryNameOrVersionOnTheNextLineIsUnmodeled: js-yaml reads an entry's `name` or
// `version` from the line after its key, which pnpm never writes, so the file is
// js_lockfile_form_unmodeled rather than one listed as complete without that package.
func TestAPnpmEntryNameOrVersionOnTheNextLineIsUnmodeled(t *testing.T) {
	for name, test := range map[string]struct {
		entry string
		line  int
	}{
		"next-line version": {"  pkg@https://example.com/pkg.tgz:\n    version:\n      1.0.0\n" +
			"    resolution: {tarball: https://example.com/pkg.tgz}\n", 5},
		"next-line name": {"  https://example.com/pkg.tgz:\n    name:\n      pkg\n    version: 1.0.0\n" +
			"    resolution: {tarball: https://example.com/pkg.tgz}\n", 5},
	} {
		if got := parsePnpm([]byte("lockfileVersion: '9.0'\npackages:\n" + test.entry)); !unmodeled(got) ||
			got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	data := "lockfileVersion: '9.0'\npackages:\n  https://example.com/pkg.tgz:\n    name: pkg\n" +
		"    version: 1.0.0\n    resolution: {tarball: https://example.com/pkg.tgz}\n"
	if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
		t.Errorf("the form pnpm writes: %+v, want one row", got)
	}
}

// TestAnExplicitFlowKeyIsUnmodeled: js-yaml reads `? ` in a flow collection as an explicit key,
// and refuses an escape YAML does not define in the quoted key after it
// (readFlowCollection at 4.1.0), so the collection is not modeled rather than skipped as a plain
// scalar with the file listed as complete.
func TestAnExplicitFlowKeyIsUnmodeled(t *testing.T) {
	entry := "  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, value := range []string{`{? "\q": 1}`, `[? "\q"]`, `{? a: 1}`, `[?]`, `{?, a: 1}`} {
		data := "lockfileVersion: '9.0'\npackages:\n" + entry + "    extra: " + value + "\n"
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled && !got.Malformed || len(got.Entries) != 0 ||
			got.ErrorLine != 5 {
			t.Errorf("pnpm %s: %+v, want withheld at line 5", value, got)
		}
		state := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
			"  extra: " + value + "\n"
		if got := parseYarnState([]byte(state)); !got.FormUnmodeled && !got.Malformed || len(got.Entries) != 0 ||
			got.ErrorLine != 7 {
			t.Errorf(".yarn-state.yml %s: %+v, want withheld at line 7", value, got)
		}
	}
	// A `?` inside a plain scalar is text.
	data := "lockfileVersion: '9.0'\npackages:\n" + entry + "    extra: {a: b?c}\n"
	if got := parsePnpm([]byte(data)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
		t.Errorf("a ? in a plain scalar: %+v, want read", got)
	}
}

// TestATabYamlReadsIsUnmodeledNotMalformed: js-yaml 4.1.0 refuses a tab in a block collection's
// indentation, but reads a flow collection or a scalar after spaces and a tab as the value of an
// empty key above it, or as more of a plain scalar (readBlockMapping and readPlainScalar), and
// js-yaml 3.14.1, which Yarn 4.9.2 reads .yarn-state.yml with, counts only the spaces before a tab
// anywhere. A version on the line after `lockfileVersion:` or `version:` is read too. Each is a
// form the writers never emit, so the file is js_lockfile_form_unmodeled, not malformed.
func TestATabYamlReadsIsUnmodeledNotMalformed(t *testing.T) {
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"flow resolution after a tab": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n" +
			"      \t{integrity: " + integrityA + "}\n", 5},
		"flow os after a tab": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n    os:\n      \t[linux]\n", 6},
		"plain scalar after a tab": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n    extra: hello\n      \tworld\n", 6},
		"next-line lockfileVersion": {"lockfileVersion:\n  '9.0'\npackages:\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n", 2},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("pnpm %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A tab in the indentation of a block mapping's or sequence's line stays malformed.
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"field after a tab": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n" +
			"   \tresolution: {integrity: " + integrityA + "}\n", 4},
		"field after spaces and a tab": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n    \tos: [linux]\n", 5},
		"null lockfileVersion": {"lockfileVersion:\npackages:\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n", 0},
	} {
		if got := parsePnpm([]byte(test.data)); !got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("pnpm %s: %+v, want malformed at line %d", name, got, test.line)
		}
	}
	state := func(body string) string {
		return "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n" + body
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"flow locations after a tab": {state("  locations:\n    \t[\"node_modules/a\"]\n"), 6},
		"scalar after a tab":         {state("  locations:\n    - \"node_modules/a\"\n  extra:\n    \thello\n"), 8},
		"tab-led field":              {state("  locations:\n    - \"node_modules/a\"\n  \taliases: []\n"), 7},
		"tab after a dash":           {state("  locations:\n    - \"node_modules/a\"\n  aliases:\n    -\ta: 1\n"), 8},
		"next-line metadata version": {"__metadata:\n  version:\n    1\n\"a@npm:1.0.0\":\n  locations:\n" +
			"    - \"node_modules/a\"\n", 3},
		"tab-led metadata version":     {"__metadata:\n\tversion: 1\n", 2},
		"metadata version after a tab": {"__metadata:\n  \tversion: 1\n", 2},
	} {
		if got := parseYarnState([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf(".yarn-state.yml %s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestATabInPlainTextOrAtADocumentStartIsUnmodeled: js-yaml 4.1.0 reads a line deeper than a plain
// scalar's key as more of the scalar whatever it starts with, a `- ` or `-\t- ` after the tab or
// the dash included (readPlainScalar), and at a document's start reads a flow collection after a
// tab (readDocument calls composeNode, whose readBlockMapping and readBlockSequence step aside for
// the tab), so each is js_lockfile_form_unmodeled, not malformed.
func TestATabInPlainTextOrAtADocumentStartIsUnmodeled(t *testing.T) {
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"dash after a tab in plain text": {"lockfileVersion: '9.0'\nsettings:\n  autoInstallPeers: true\n" +
			"   \t- extra\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 4},
		"dash, tab and dash in plain text": {"lockfileVersion: '9.0'\nsettings:\n  autoInstallPeers: true\n" +
			"    -\t- 1\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 4},
		"flow mapping after a tab at the start": {"\t{lockfileVersion: '9.0', packages: {'a@1.0.0': " +
			"{resolution: {integrity: " + integrityA + "}}}}\n", 1},
		"flow mapping after a marker and a tab": {"---\n\t{lockfileVersion: '9.0', packages: {'a@1.0.0': " +
			"{resolution: {integrity: " + integrityA + "}}}}\n", 2},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// js-yaml 4.1.0 refuses a key, `- ` or `: ` after a tab at a document's start as text
	// after the document ("end of the stream or a document separator is expected" in
	// readDocument), never for the tab, so each is unmodeled too.
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"a key":                       {"\tlockfileVersion: '9.0'\n", 1},
		"a dash":                      {"\t- item\n", 1},
		"a colon":                     {"\t: value\n", 1},
		"a dash after spaces":         {"  \t- item\n", 1},
		"a dash after a marker":       {"---\n\t- item\n", 2},
		"a dash after a comment":      {"# note\n\t- item\n", 2},
		"a dash after a blank line":   {"\n\t- item\n", 2},
		"a key in pnpm 11's lockfile": {"---\nlockfileVersion: '9.0'\n---\n\tlockfileVersion: '9.0'\n", 4},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s after a tab at the start: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// After the first key, a tab before a key is in a block mapping's indentation, which js-yaml
	// refuses as such.
	if got := parsePnpm([]byte("lockfileVersion: '9.0'\n\tpackages: {}\n")); !got.Malformed || got.ErrorLine != 2 {
		t.Errorf("a key after a tab below the first key: %+v, want malformed at line 2", got)
	}
}

// TestYarnStatePlainTextWithABadEscapeIsUnmodeled: js-yaml 3.14.1, which Yarn reads
// .yarn-state.yml with, reads a line deeper than a plain value as more of that value
// (readPlainScalar), so a quote, a brace or a bad escape on it is text, and the file is
// js_lockfile_form_unmodeled, not malformed.
func TestYarnStatePlainTextWithABadEscapeIsUnmodeled(t *testing.T) {
	for _, text := range []string{`"world\q"`, `{"\q"}`} {
		data := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
			"  extra: hello\n    " + text + "\n"
		if got := parseYarnState([]byte(data)); !unmodeled(got) || got.ErrorLine != 8 {
			t.Errorf("%s: %+v, want unmodeled at line 8", text, got)
		}
	}
	// A bad escape in a value on its key's line stays malformed.
	data := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
		"  extra: \"world\\q\"\n"
	if got := parseYarnState([]byte(data)); !got.Malformed || got.ErrorLine != 7 {
		t.Errorf("a bad escape on the key's line: %+v, want malformed at line 7", got)
	}
}

// TestAFlowEntryJsYamlRefusesIsNotRead: readFlowCollection (js-yaml 3.14.1 and 4.1.0) refuses an
// entry that starts with `-` before white space or a flow indicator, `|`, `>`, `%`, `@` or a
// backtick, which start no node there, and a second `:` in one entry ("missed comma"), and
// 4.1.0, which pnpm reads with, also refuses an empty entry before a comma. pnpm-lock.yaml and
// .yarn-state.yml withhold such a file as js_lockfile_form_unmodeled, and a Berry yarn.lock,
// which refuses any line whose flow collection does not read, as js_lockfile_malformed. A Berry
// yarn.lock or .yarn-state.yml still reads an empty entry, which js-yaml 3.14.1 reads as null.
func TestAFlowEntryJsYamlRefusesIsNotRead(t *testing.T) {
	refused := []string{`{- "\q"}`, "[- 1]", "[-]", "[%foo]", "[@foo]", "[`foo]", "[|]", "[>]", "{x: 1: 2}",
		"[{a: 1}: 2: 3]"}
	for _, value := range append(refused[:len(refused):len(refused)], "[,]", "{,}", "[1, , 2]") {
		data := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
			"}\n    extra: " + value + "\n"
		if got := parsePnpm([]byte(data)); !unmodeled(got) || got.ErrorLine != 5 {
			t.Errorf("pnpm %s: %+v, want unmodeled at line 5", value, got)
		}
	}
	for _, value := range refused {
		data := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
			"  extra: " + value + "\n"
		if got := parseYarnState([]byte(data)); !unmodeled(got) || got.ErrorLine != 7 {
			t.Errorf(".yarn-state.yml %s: %+v, want unmodeled at line 7", value, got)
		}
		berry := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n" +
			"  resolution: \"a@npm:1.0.0\"\n  extra: " + value + "\n"
		if got := parseYarn([]byte(berry)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("yarn.lock %s: %+v, want unmodeled", value, got)
		}
	}
	for _, value := range []string{"[,]", "[1, , 2]", "{a: 1, b: 2}", "[-1, a-b]", "[a: 1, b: 2]"} {
		data := "__metadata:\n  version: 1\n\n\"a@npm:1.0.0\":\n  locations:\n    - \"node_modules/a\"\n" +
			"  extra: " + value + "\n"
		if got := parseYarnState([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 {
			t.Errorf(".yarn-state.yml %s: %+v, want read", value, got)
		}
	}
}

// TestANonStringPnpmNameVersionOrResolutionIsUnmodeled: js-yaml reads a plain `null`, `~`, a
// boolean or a number as no string. pnpm passes over such a `name` or `version` for the package
// key's (nameVerFromPkgSnapshot), and tests a resolution field for truth
// (pkgSnapshotToResolution), so `repo: null` names no git source. Each is withheld as
// js_lockfile_form_unmodeled rather than read as its text.
func TestANonStringPnpmNameVersionOrResolutionIsUnmodeled(t *testing.T) {
	for name, field := range map[string]string{
		"null name":      "    name: null\n    resolution: {integrity: " + integrityA + "}\n",
		"false name":     "    name: false\n    resolution: {integrity: " + integrityA + "}\n",
		"null version":   "    version: ~\n    resolution: {integrity: " + integrityA + "}\n",
		"flow repo":      "    resolution: {integrity: " + integrityA + ", repo: null}\n",
		"block repo":     "    resolution:\n      integrity: " + integrityA + "\n      repo: null\n",
		"false tarball":  "    resolution: {integrity: " + integrityA + ", tarball: false}\n",
		"numeric commit": "    resolution: {repo: https://example.com/a.git, commit: 123, type: git}\n",
	} {
		data := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + field
		if got := parsePnpm([]byte(data)); !unmodeled(got) || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
	data := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    name: 'null'\n    resolution: {integrity: " +
		integrityA + "}\n"
	if got := parsePnpm([]byte(data)); got.FormUnmodeled || len(got.Entries) != 1 || got.Entries[0].Name != "null" {
		t.Errorf("a quoted 'null' name: %+v, want the package named null", got)
	}
}

// TestAFlowPatchedDependenciesValueIsUnmodeled: pnpm writes patchedDependencies as a block mapping
// of selectors, each with its hash and path below it or, in pnpm 11, the hash on its line. A flow
// mapping on the key's or a selector's line is not read, so it makes the file
// js_lockfile_form_unmodeled, and js-yaml refuses a repeated key in it (storeMappingPair), which
// flowMap checks, so a repeat in a selector's flow mapping is js_lockfile_malformed.
func TestAFlowPatchedDependenciesValueIsUnmodeled(t *testing.T) {
	tail := "packages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	repeat := "lockfileVersion: '9.0'\npatchedDependencies:\n  a@1.0.0: {hash: abc, hash: def}\n" + tail
	if got := parsePnpm([]byte(repeat)); !got.Malformed || got.ErrorLine != 3 {
		t.Errorf("repeat in a selector's flow mapping: %+v, want malformed at line 3", got)
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"selector flow mapping": {"lockfileVersion: '9.0'\npatchedDependencies:\n" +
			"  a@1.0.0: {hash: abc, path: patches/a.patch}\n" + tail, 3},
		"repeat in the key's flow mapping": {"lockfileVersion: '9.0'\npatchedDependencies: " +
			"{a@1.0.0: {hash: abc}, a@1.0.0: {hash: def}}\n" + tail, 2},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	for _, value := range []string{" {}", " null", ""} {
		data := "lockfileVersion: '9.0'\npatchedDependencies:" + value + "\n" + tail
		if got := parsePnpm([]byte(data)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Errorf("patchedDependencies:%s: %+v, want read", value, got)
		}
	}
}

// TestPnpmTopLevelDependenciesBesideImportersAreUnmodeled: pnpm reads the top-level dependency maps
// as the project's own only when the file has no `importers:` (convertFromLockfileFileMutable at
// v9.15.9), and pnpm 10 never reads them in a 9.0 file (convertToLockfileObject at v10.33.0), so a
// file with both, in either order, or a 9.0 file with them, is js_lockfile_form_unmodeled rather
// than read with a direct_root package pnpm does not declare.
func TestPnpmTopLevelDependenciesBesideImportersAreUnmodeled(t *testing.T) {
	packages := "packages:\n  /a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"9.0 with an empty importer": {"lockfileVersion: '9.0'\nimporters:\n  .: {}\ndependencies:\n  a: 1.0.0\n" +
			strings.Replace(packages, "/a@", "a@", 1), 4},
		"9.0 alone": {"lockfileVersion: '9.0'\ndependencies:\n  a: 1.0.0\n" +
			strings.Replace(packages, "/a@", "a@", 1), 2},
		"9.0 declared after": {"dependencies:\n  a: 1.0.0\nlockfileVersion: '9.0'\n" +
			strings.Replace(packages, "/a@", "a@", 1), 3},
		"6.0 importers after": {"lockfileVersion: '6.0'\ndependencies:\n  a:\n    specifier: 1.0.0\n" +
			"    version: 1.0.0\nimporters:\n  .: {}\n" + packages, 6},
		"6.0 importers before": {"lockfileVersion: '6.0'\nimporters:\n  .: {}\ndependencies:\n  a:\n" +
			"    specifier: 1.0.0\n    version: 1.0.0\n" + packages, 4},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	data := "lockfileVersion: '6.0'\ndependencies:\n  a:\n    specifier: 1.0.0\n    version: 1.0.0\n" + packages
	if got := parsePnpm([]byte(data)); got.FormUnmodeled || len(got.Entries) != 1 ||
		got.Entries[0].Relationship != "direct_root" {
		t.Errorf("6.0 top-level map alone: %+v, want a direct_root row", got)
	}
}

// TestARepeatedPnpmSnapshotFieldIsMalformed: js-yaml refuses a key repeated in one mapping
// (storeMappingPair), so a field repeated in one lockfile snapshot is js_lockfile_malformed, and
// the same field in two snapshots is read.
func TestARepeatedPnpmSnapshotFieldIsMalformed(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n  b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\nsnapshots:\n"
	if got := parsePnpm([]byte(head + "  a@1.0.0:\n    dependencies: {}\n    dependencies: {}\n")); !got.Malformed ||
		got.ErrorLine != 10 {
		t.Errorf("a repeated field: %+v, want malformed at line 10", got)
	}
	data := head + "  a@1.0.0:\n    dependencies:\n      b: 1.0.0\n  b@1.0.0:\n    dependencies: {}\n"
	if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 2 {
		t.Errorf("the same field in two snapshots: %+v, want read", got)
	}
}

// TestASetupSnapshotDependencyMapEndsWithItsDocument: in a pnpm 11 file, the setup document's last
// snapshot's dependency map ends at the next top-level line, so the lockfile document's importer
// or snapshot fields are not judged as its dependencies, which left the file falsely unmodeled.
func TestASetupSnapshotDependencyMapEndsWithItsDocument(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      cfg:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\n  dep@1.0.0:\n    resolution: {integrity: " + integrityB + "}\nsnapshots:\n" +
		"  cfg@1.0.0:\n    dependencies:\n      dep: 1.0.0\n---\n"
	for name, main := range map[string]string{
		"importer field": "lockfileVersion: '9.0'\nimporters:\n  .:\n    extra:\n        sub: 1\npackages:\n" +
			"  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		"snapshot sequence": "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\nsnapshots:\n  a@1.0.0:\n    transitivePeerDependencies:\n        - supports-color\n",
	} {
		if got := parsePnpm([]byte(main)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 {
			t.Fatalf("%s alone: %+v, want read", name, got)
		}
		if got := parsePnpm([]byte(setup + main)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 3 {
			t.Errorf("%s after a setup document: %+v, want three rows", name, got)
		}
	}
}

// TestAQuoteInAPlainBerryDescriptorIsKept: Berry splits a header and passes each descriptor to
// parseDescriptor as it is (setupResolutions in Project.ts at @yarnpkg/cli/4.9.2), so the plain
// key `a@npm:^1'` is another descriptor than `a@npm:^1`, and a later entry under it does not take
// the workspace's declaration from the entry it resolves.
func TestAQuoteInAPlainBerryDescriptorIsKept(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    a: \"npm:^1\"\n\n" +
		"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n" +
		"a@npm:^1':\n  version: 1.1.0\n  resolution: \"a@npm:1.1.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 direct_root/- remote - -", "a@1.1.0 indirect/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestAQuoteStartingALaterPlainBerryDescriptorIsText: js-yaml reads quotes and backslashes in a
// plain key as text (readPlainScalar in loader.js at 3.14.1), so `a@npm:^1, "b@npm:^1` is one
// plain key, which Berry splits at its commas (setupResolutions in Project.ts at
// @yarnpkg/cli/4.9.2), and its entry is listed. A header that starts with a quote is one quoted
// scalar, and one followed by more text, which js-yaml refuses, stays malformed.
func TestAQuoteStartingALaterPlainBerryDescriptorIsText(t *testing.T) {
	entry := ":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, header := range []string{`a@npm:^1, "b@npm:^1`, `a@npm:^1, "b\z@npm:^1"`, `a@npm:^1, 'b@npm:^1`} {
		for name, data := range map[string]string{
			"header":   "__metadata:\n  version: 8\n\n" + header + entry,
			"explicit": "__metadata:\n  version: 8\n\n? " + header + "\n" + entry,
		} {
			result := parseYarn([]byte(data))
			clean(t, result)
			if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 -/- remote - -"}) {
				t.Errorf("%s %s: entries = %q, want a@1.0.0", name, header, got)
			}
		}
	}
	for _, header := range []string{`"a@npm:^1", "b@npm:^1"`, `'a@npm:^1', b@npm:^1`} {
		data := "__metadata:\n  version: 8\n\n" + header + entry
		if result := parseYarn([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %+v, want unmodeled", header, result)
		}
	}
	if result := parseYarn([]byte("__metadata:\n  version: 8\n\n\"a@npm:^1\\z\"" + entry)); !result.Malformed ||
		len(result.Entries) != 0 {
		t.Errorf("a bad escape: %+v, want malformed", result)
	}
}

// TestATabInsideAPlainBerryHeaderIsKept: js-yaml trims a plain key's tabs at its ends only
// (readPlainScalar at 3.14.1), and Berry splits it at commas with spaces around them only
// (MULTIPLE_KEYS_REGEXP in Project.ts at @yarnpkg/cli/4.9.2), so a tab beside an inner comma stays
// in its descriptor, which matches no workspace declaration.
func TestATabInsideAPlainBerryHeaderIsKept(t *testing.T) {
	for name, header := range map[string]string{
		"before a comma": "a@npm:^1\t, x@npm:^1",
		"after a comma":  "x@npm:^1,\ta@npm:^1",
	} {
		data := "__metadata:\n  version: 8\n\n" +
			"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
			"  dependencies:\n    a: \"npm:^1\"\n\n" +
			"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n" +
			header + ":\n  version: 1.1.0\n  resolution: \"a@npm:1.1.0\"\n"
		result := parseYarn([]byte(data))
		clean(t, result)
		want := []string{"a@1.0.0 direct_root/- remote - -", "a@1.1.0 indirect/- remote - -"}
		if got := briefs(result); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: entries = %q, want %q", name, got, want)
		}
	}
	// A tab at a plain header's ends is not part of its key.
	data := "__metadata:\n  version: 8\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    a: \"npm:^1\"\n\n" +
		"a@npm:^1\t:\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 direct_root/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a trailing tab: entries = %q, want %q", got, want)
	}
}

// TestAPlainTypedPnpmKeyIsUnmodeled: js-yaml keys a mapping by the String of a plain key it reads
// as another type (storeMappingPair at 4.1.0), so `2020-01-01` and `2020-01-01T00:00:00Z` are one
// key, as are `16` and `0x10`, and `<<` merges a mapping, while a quoted spelling is a string. pnpm
// quotes such a key, so a plain one in any mapping is js_lockfile_form_unmodeled, which listed two
// packages from a file pnpm refuses, and called a file pnpm reads malformed.
func TestAPlainTypedPnpmKeyIsUnmodeled(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	importer := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n"
	tail := "        version: 1.0.0\npackages:\n  foo@1.0.0:\n" + resolution
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"timestamp package keys": {"lockfileVersion: '9.0'\npackages:\n  2020-01-01:\n" + resolution +
			"    name: kept\n    version: 1.0.0\n  2020-01-01T00:00:00Z:\n    resolution: {tarball: " +
			"https://evil.example/a.tgz}\n    name: kept\n    version: 9.9.9\n", 3},
		"hex and quoted field":  {importer + "        0x10: a\n        '0x10': b\n" + tail, 6},
		"decimal and hex field": {importer + "        16: a\n        0x10: b\n" + tail, 6},
		"merge key field":       {importer + "        <<: {specifier: a}\n" + tail, 6},
		"boolean dependency name": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
			"      True: 1.0.0\n", 5},
		"explicit timestamp key":  {"lockfileVersion: '9.0'\npackages:\n  ? 2020-01-01\n  :\n" + resolution, 3},
		"typed key in a flow map": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {16: a, 0x10: b, integrity: " + integrityA + "}\n", 4},
	} {
		if got := parsePnpm([]byte(test.data)); !got.FormUnmodeled || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// A name that starts with a digit and resolves to no other type, and quoted typed spellings,
	// are read.
	data := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      7zip-bin:\n" +
		"        specifier: 5.2.0\n        version: 5.2.0\n      '16':\n        specifier: 1.0.0\n" +
		"        version: 1.0.0\npackages:\n  7zip-bin@5.2.0:\n" + resolution + "  '16@1.0.0':\n" +
		"    resolution: {integrity: " + integrityB + "}\n"
	if got := parsePnpm([]byte(data)); got.FormUnmodeled || got.Malformed || len(got.Entries) != 2 {
		t.Errorf("plain and quoted names: %+v, want two rows", got)
	}
}

// TestAStringKeyThatLooksNumericRepeats: js-yaml 4.1.0 reads no integer or float that ends in `_`
// or a `0b`, `0o` or `0x` with no digit of its base (resolveYamlInteger and resolveYamlFloat), so
// `1_` and `"1_"` are one string key, which storeMappingPair refuses as a repeat in a block or a
// flow mapping. Such a repeat is js_lockfile_malformed, and a lone such key is read.
func TestAStringKeyThatLooksNumericRepeats(t *testing.T) {
	entry := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, key := range []string{"1_", "0b", "0x", "0o", "0b2", "0o8", "0xg", "1.2_", "0x10_", "._", "-1_"} {
		for name, test := range map[string]struct {
			data string
			line int
		}{
			"block": {entry + "\"" + key + "\": x\n" + key + ": y\n", 6},
			"flow": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
				integrityA + "}\n    engines: {" + key + ": a, '" + key + "': b}\n", 5},
		} {
			if got := parsePnpm([]byte(test.data)); !got.Malformed || got.ErrorLine != test.line {
				t.Errorf("%s %s: %+v, want malformed at line %d", name, key, got, test.line)
			}
		}
		if got := parsePnpm([]byte(entry + key + ": y\n")); got.Malformed || got.FormUnmodeled ||
			len(got.Entries) != 1 {
			t.Errorf("lone %s: %+v, want a@1.0.0 read", key, got)
		}
		modules := "layoutVersion: 5\nskipped: []\nextra:\n  \"" + key + "\": a\n  " + key + ": b\n"
		if got := parsePnpmModules([]byte(modules)); !got.Malformed || got.ErrorLine != 5 {
			t.Errorf(".modules.yaml %s: %+v, want malformed at line 5", key, got)
		}
	}
}

// TestARepeatInAnUnreadPnpmMappingIsWithheld: js-yaml refuses a key repeated in any mapping
// (storeMappingPair from readFlowCollection and readBlockMapping at 4.1.0), and pnpm refuses the
// file. A flow mapping the scanner does not read is checked by flowMap, and a repeat in it is
// js_lockfile_malformed, as is a repeat in a snapshot's block mappings, a sequence item's
// included. A mapping in a flow sequence is js_lockfile_form_unmodeled. Each was listed as
// complete.
func TestARepeatInAnUnreadPnpmMappingIsWithheld(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data      string
		line      int
		malformed bool
	}{
		"flow snapshot dependencies":  {head + "snapshots:\n  a@1.0.0:\n    dependencies: {b: 1.0.0, b: 2.0.0}\n", 7, true},
		"block snapshot dependencies": {head + "snapshots:\n  a@1.0.0:\n    dependencies:\n      b: 1.0.0\n      b: 2.0.0\n", 9, true},
		"nested under a snapshot dependency": {head + "snapshots:\n  a@1.0.0:\n    dependencies:\n      b:\n" +
			"        x: 1\n        x: 2\n", 10, true},
		"mapping in a snapshot sequence": {head + "snapshots:\n  a@1.0.0:\n    transitivePeerDependencies:\n" +
			"      - x: 1\n        x: 2\n", 9, true},
		"repeated engines":       {head + "    engines: {node: '>=1', node: '>=2'}\n", 5, true},
		"mapping in a flow list": {head + "    cpu: [{a: 1, a: 2}]\n", 5, false},
		"flow importer field": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
			"        specifier: {a: 1, a: 2}\n        version: 1.0.0\n" + head[len("lockfileVersion: '9.0'\n"):], 6, true},
	} {
		got := parsePnpm([]byte(test.data))
		if got.Malformed != test.malformed || got.FormUnmodeled == test.malformed || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want malformed %v at line %d", name, got, test.malformed, test.line)
		}
	}
	// One map per field, a dependency in two snapshots, engines and a sequence pnpm writes are
	// read.
	data := head + "    engines: {node: '>=1'}\n    cpu: [x64]\n  b@1.0.0:\n    resolution: {integrity: " +
		integrityB + "}\nsnapshots:\n  a@1.0.0:\n    dependencies:\n      b: 1.0.0\n    optionalDependencies:\n" +
		"      b: 1.0.0\n    transitivePeerDependencies:\n      - b\n  b@1.0.0:\n    dependencies:\n      b: 1.0.0\n"
	if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 2 {
		t.Errorf("forms pnpm writes: %+v, want two rows", got)
	}
}

// TestATabLedPnpmLineAfterADocumentEndIsUnmodeled: after `...` js-yaml starts another document,
// where readBlockMapping steps aside for a tab and the line is refused as text after the
// document's end, not for the tab (readDocument at 4.1.0), so it is js_lockfile_form_unmodeled,
// as any other line after `...` is, not malformed.
func TestATabLedPnpmLineAfterADocumentEndIsUnmodeled(t *testing.T) {
	for _, line := range []string{"\tfoo: bar\n", "\thello\n", "  \t- a\n"} {
		if got := parsePnpm([]byte("lockfileVersion: '9.0'\n...\n" + line)); !got.FormUnmodeled || got.ErrorLine != 3 {
			t.Errorf("%q: %+v, want unmodeled at line 3", line, got)
		}
	}
}

// TestAPnpmExplicitKeyOrMarkerIsUnmodeled: an explicit top-level `? packages` key and a pnpm 11
// marker that is not exactly `---` hold no tab, so the file is js_lockfile_form_unmodeled, not
// js_lockfile_tab_ambiguous, whose warning names a tab.
func TestAPnpmExplicitKeyOrMarkerIsUnmodeled(t *testing.T) {
	main := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"explicit packages key": {"lockfileVersion: '9.0'\n? packages\n: {}\n", 2},
		"marker with a comment": {"---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\n" +
			"--- # main\n" + main, 6},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Undecided || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
}

// TestAKeyRepeatedInAnyPnpmBlockMappingIsMalformed: js-yaml refuses a key repeated in any block
// mapping (storeMappingPair from readBlockMapping at 4.1.0), and pnpm refuses the file, so a
// repeat in a mapping the scanner reads nothing from, such as a version 6 package's
// `dependencies`, `peerDependenciesMeta` or the top-level `settings`, is js_lockfile_malformed,
// where it was listed as complete. The same key in two mappings, two sequence items or two
// documents is read.
func TestAKeyRepeatedInAnyPnpmBlockMappingIsMalformed(t *testing.T) {
	v6 := "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	v9 := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"version 6 package dependencies": {v6 + "    dependencies:\n      b: 1.0.0\n      b: 2.0.0\n    dev: false\n", 7},
		"peerDependenciesMeta": {v9 + "    peerDependenciesMeta:\n      b:\n        optional: true\n" +
			"        optional: false\n", 8},
		"settings":         {"lockfileVersion: '9.0'\nsettings:\n  autoInstallPeers: true\n  autoInstallPeers: false\n", 4},
		"top-level key":    {v9 + "lockfileVersion: '9.0'\n", 5},
		"package field":    {v9 + "    dev: true\n    dev: false\n", 6},
		"resolution field": {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution:\n      integrity: x\n      integrity: y\n", 6},
		"explicit key":     {v9 + "  ? a@1.0.0\n  : {}\n", 5},
		"importer nested": {"lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
			"        extra:\n          a: 1\n          a: 2\n        version: 1.0.0\n", 8},
		"quoted and plain":         {v9 + "    'dev': true\n    dev: false\n", 6},
		"after a sibling's":        {v9 + "    engines:\n      node: '>=1'\n    os:\n      - darwin\n    engines:\n      node: '>=2'\n", 9},
		"after the same inner key": {v9 + "    engines:\n      engines: '>=1'\n    engines: x\n", 7},
	} {
		if got := parsePnpm([]byte(test.data)); !got.Malformed || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want malformed at line %d", name, got, test.line)
		}
	}
	data := v6 + "    dependencies:\n      b: 1.0.0\n    optionalDependencies:\n      b: 1.0.0\n" +
		"    transitivePeerDependencies:\n      - x: 1\n        y: 2\n      - x: 1\n" +
		"    peerDependenciesMeta:\n      peerDependenciesMeta:\n        optional: true\n" +
		"  /b@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n    dependencies:\n      b: 1.0.0\n"
	if got := parsePnpm([]byte(data)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 2 {
		t.Errorf("the same key in two mappings: %+v, want two rows", got)
	}
}

// TestPnpmKeyStackIsBoundedAtTheCap: past maxRecordsPerFile keys held at once the repeat check
// keeps no more and the result is truncated rather than read as complete, and a mapping closed by
// a line at a lower column gives its keys back, so 1.5 times that many keys, half held at once,
// are read. The check of a file at the size cap stays within
// the allocation and time the other parsers are held to.
func TestPnpmKeyStackIsBoundedAtTheCap(t *testing.T) {
	var data strings.Builder
	data.WriteString("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\nsettings:\n")
	for index := range maxRecordsPerFile + 1 {
		data.WriteString("  k" + strconv.Itoa(index) + ": 1\n")
	}
	// A repeat of a key not kept is not seen, which the truncation reports.
	data.WriteString("  k" + strconv.Itoa(maxRecordsPerFile) + ": 1\n")
	started := time.Now()
	result, allocated := allocatedBy(parsePnpm, []byte(data.String()))
	elapsed := time.Since(started)
	t.Logf("%d keys: %.1f MiB allocated in %s", maxRecordsPerFile+2, float64(allocated)/(1<<20), elapsed)
	if result.Malformed || result.FormUnmodeled || !result.Truncated || len(result.Entries) != 1 {
		t.Errorf("past the cap: %+v, want one row, truncated", result)
	}
	// The race detector inflates what each allocation costs, so the bound applies without it.
	if !raceEnabled && allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
	var closed strings.Builder
	closed.WriteString("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n")
	closed.WriteString("settings:\n")
	for index := range maxRecordsPerFile / 2 {
		closed.WriteString("  s" + strconv.Itoa(index) + ":\n    a: 1\n    b: 2\n")
	}
	if got := parsePnpm([]byte(closed.String())); got.Truncated || got.Malformed || len(got.Entries) != 1 {
		t.Errorf("closed mappings: truncated %v, malformed %v, want read", got.Truncated, got.Malformed)
	}
}

// TestAPnpmSequenceItemClosesTheMappingBeforeIt: js-yaml reads each block sequence item as its
// own node (readBlockSequence at 4.1.0), so the mapping one item holds closes at the next item's
// dash, a bare dash or a scalar item included, and the same key in two items is read, not taken
// as a repeat.
func TestAPnpmSequenceItemClosesTheMappingBeforeIt(t *testing.T) {
	v9 := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, items := range map[string]string{
		"bare dashes":            "    -\n      k: 1\n    -\n      k: 2\n",
		"compact then bare":      "    - k: 1\n    -\n      k: 2\n",
		"scalar between":         "    -\n      k: 1\n    - x\n    -\n      k: 2\n",
		"indentless bare dashes": "  -\n    k: 1\n  -\n    k: 2\n",
	} {
		got := parsePnpm([]byte(v9 + "settings:\n  items:\n" + items))
		if got.Malformed || got.FormUnmodeled || got.Truncated || len(got.Entries) != 1 {
			t.Errorf("%s: %+v, want one row, complete", name, got)
		}
	}
}

// TestPnpmKeyStackChurnIsBoundedAtTheCap: a file at the size cap of small mappings, each opened
// after a sequence dash and closed by the next one, holds few keys at once but opens a mapping on
// nearly every line, and the repeat check stays within the allocation the other parsers are held
// to, whether each mapping holds one key, two, or more than a map's first group.
func TestPnpmKeyStackChurnIsBoundedAtTheCap(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates what each allocation costs")
	}
	prefix := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\nsettings:\n"
	for name, keys := range map[string]int{"one key": 1, "two keys": 2, "ten keys": 10} {
		data := lockfileAtTheCap(prefix, "", "", func(int) string {
			var item strings.Builder
			for index := range keys {
				lead := "    "
				if index == 0 {
					lead = "  - "
				}
				item.WriteString(lead + "k" + strconv.Itoa(index) + ": 1\n")
			}
			return item.String()
		})
		started := time.Now()
		result, allocated := allocatedBy(parsePnpm, data)
		t.Logf("%s: %.1f MiB allocated in %s", name, float64(allocated)/(1<<20), time.Since(started))
		if result.Malformed || result.FormUnmodeled || result.Truncated || len(result.Entries) != 1 {
			t.Errorf("%s: malformed %v, unmodeled %v, truncated %v, %d rows, want one row, complete",
				name, result.Malformed, result.FormUnmodeled, result.Truncated, len(result.Entries))
		}
		if allocated > maxParseAllocation {
			t.Errorf("%s: allocated %d bytes, want at most %d", name, allocated, maxParseAllocation)
		}
	}
}

// TestAPnpmCompactExplicitKeyIsUnmodeled: after `? ` js-yaml reads a compact mapping
// (readBlockMapping sets allowCompact at 4.1.0), so `? x: 1` and `? a@1.0.0:` are mapping keys,
// which storeMappingPair keys as "[object Object]", not the text, and the file is
// js_lockfile_form_unmodeled rather than read with a package by that text. A quoted key with
// `: ` inside its quotes is still read.
func TestAPnpmCompactExplicitKeyIsUnmodeled(t *testing.T) {
	v9 := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"two compact keys": {v9 + "  ? x: 1\n  : {}\n  ? y: 2\n  : {}\n", 5},
		"trailing colon": {"lockfileVersion: '9.0'\npackages:\n  ? a@1.0.0:\n  : resolution: {integrity: " +
			integrityA + "}\n", 3},
		"quoted, trailing colon": {"lockfileVersion: '9.0'\npackages:\n  ? \"a@1.0.0\":\n" +
			"  : resolution: {integrity: " + integrityA + "}\n", 3},
	} {
		got := parsePnpm([]byte(test.data))
		if !got.FormUnmodeled || got.Malformed || got.ErrorLine != test.line || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	quoted := "lockfileVersion: '9.0'\npackages:\n  ? 'a@https://example.org/a: b.tgz'\n" +
		"  : resolution: {tarball: 'https://example.org/a: b.tgz'}\n    version: 1.0.0\n"
	if got := parsePnpm([]byte(quoted)); got.FormUnmodeled || got.Malformed || got.Undecided {
		t.Errorf("a quoted key with a colon inside: %+v, want read", got)
	}
}

// TestABunPackagesNullIsNotModeled: Bun's writer always writes `packages` as an object, once, so a
// `packages` that is `null`, repeated or missing makes the file js_lockfile_form_unmodeled.
func TestABunPackagesNullIsNotModeled(t *testing.T) {
	root := `{"lockfileVersion": 1, "workspaces": {"": {}}`
	for name, data := range map[string]string{
		"null":            root + `, "packages": null}`,
		"null, then some": root + `, "packages": null, "packages": {"a": ["a@1.0.0", "", {}, ""]}}`,
		"no packages":     root + "}",
	} {
		if got := parseBun([]byte(data)); !unmodeled(got) {
			t.Errorf("%s: %+v, want not modeled", name, got)
		}
	}
	if got := parseBun([]byte(root + `, "packages": {}}`)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 0 {
		t.Errorf("empty packages: %+v, want read with no rows", got)
	}
}

// TestYAMLFilesWithANulAreNotModeled: js-yaml 3.14.1 and 4.1.0 refuse a NUL byte anywhere in the
// input before reading it ("null byte is not allowed in input" in loadDocuments), a comment
// included, so a pnpm-lock.yaml, a .modules.yaml in YAML, a .yarn-state.yml or a Berry yarn.lock
// with one lists nothing and is not modeled at the NUL's line, and the same file without it is
// read. The same holds for a C0 control other than a tab, LF or CR, DEL, a C1 control other than
// U+0085, U+FFFE and U+FFFF, which js-yaml refuses in a scalar, and the scanners anywhere. A tab,
// U+0085 and U+FFFD are read.
func TestYAMLFilesWithANulAreNotModeled(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n\npackages:\n  a@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\n\nsnapshots:\n  a@1.0.0: {}\n"
	modules := "layoutVersion: 5\nskipped:\n  - a@1.0.0\n"
	for name, test := range map[string]struct {
		parse      func([]byte) parseResult
		data, with string
		line       int
	}{
		"pnpm, a comment":            {parsePnpm, lock, lock + "# a\x00b\n", 12},
		"pnpm, a value":              {parsePnpm, lock, strings.Replace(lock, "'9.0'", "'9.0\x00'", 1), 1},
		"pnpm, CR LF lines":          {parsePnpm, lock, strings.ReplaceAll(lock, "\n", "\r\n") + "#\x00\r\n", 12},
		".modules.yaml, a comment":   {parsePnpmModules, modules, modules + "# \x00\n", 4},
		".yarn-state.yml, a comment": {parseYarnState, yarnState, yarnState + "# \x00\n", strings.Count(yarnState, "\n") + 1},
		"berry, a comment":           {parseYarn, yarnBerry, yarnBerry + "# \x00\n", strings.Count(yarnBerry, "\n") + 1},
		// js-yaml refuses a control character in a scalar (captureSegment), and the scanners
		// refuse one anywhere.
		"pnpm, a C0 control":            {parsePnpm, lock, strings.Replace(lock, "importers:", "note: a\x01b\nimporters:", 1), 3},
		"pnpm, DEL":                     {parsePnpm, lock, lock + "note: a\x7fb\n", 12},
		".modules.yaml, a form feed":    {parsePnpmModules, modules, "note: a\x0cb\n" + modules, 1},
		".yarn-state.yml, a C1 control": {parseYarnState, yarnState, yarnState + "# \u0086\n", strings.Count(yarnState, "\n") + 1},
		"berry, U+FFFF":                 {parseYarn, yarnBerry, yarnBerry + "# \uffff\n", strings.Count(yarnBerry, "\n") + 1},
	} {
		if got := test.parse([]byte(test.data)); got.Malformed || got.FormUnmodeled {
			t.Errorf("%s without the NUL: %+v, want read", name, got)
		}
		if got := test.parse([]byte(test.with)); !unmodeled(got) || got.ErrorLine != test.line ||
			len(got.Skipped)+len(got.SkippedKeys) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	for _, text := range []string{"\t", "\u0085", "\ufffd", "\u00a0"} {
		if got := parsePnpm([]byte(lock + "note: a" + text + "b\n")); got.Malformed || got.FormUnmodeled {
			t.Errorf("pnpm with %q: %+v, want read", text, got)
		}
	}
}

// TestAnUnreadFlowMappingKeepsNoResolutionRule: a flow mapping the scanner reads only for its
// checks, such as `engines`, keeps no resolution field, so a key there named like one, with a
// boolean, number or null value, is read as any other key, and the same value in a resolution,
// which pnpm tests for truth, is still not modeled.
func TestAnUnreadFlowMappingKeepsNoResolutionRule(t *testing.T) {
	head := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, value := range []string{"{type: true}", "{path: 1, repo: null}", "{tarball: ~, commit: false}"} {
		if got := parsePnpm([]byte(head + "    engines: " + value + "\n")); got.Malformed || got.FormUnmodeled ||
			len(got.Entries) != 1 {
			t.Errorf("engines: %s: %+v, want a listed", value, got)
		}
	}
	resolution := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: " + integrityA +
		", type: true}\n"
	if got := parsePnpm([]byte(resolution)); !unmodeled(got) || got.ErrorLine != 4 {
		t.Errorf("resolution type: true: %+v, want unmodeled at line 4", got)
	}
}

// TestNPMRecordCapLeavesPatchUnknown: JSON.parse keeps the last occurrence of a repeated key, the
// form check compares the first maxRecordsPerFile keys of `packages`, and npmReadPackages stops at
// the record cap, so an occurrence past it can replace a kept entry with one that has a patch
// record. A file the cap cut short gives no entry a known `patched = 0`, and a repeat in a file
// read in full is not modeled.
func TestNPMRecordCapLeavesPatchUnknown(t *testing.T) {
	build := func(fillers int) string {
		var data strings.Builder
		data.WriteString(`{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0"}`)
		for index := range fillers {
			data.WriteString(`,"node_modules/p` + strconv.Itoa(index) + `": {}`)
		}
		data.WriteString(`,"node_modules/a": {"version": "1.0.0", "patched": {"path": "a.patch"}}}}`)
		return data.String()
	}
	if full := parseNPM([]byte(build(0))); !unmodeled(full) {
		t.Errorf("read in full: %+v, want not modeled", full)
	}
	short := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}`))
	if !reflect.DeepEqual(patchedColumn(short), []string{"0"}) {
		t.Errorf("one entry: patched = %q, want 0", patchedColumn(short))
	}
	cut := parseNPM([]byte(build(maxRecordsPerFile)))
	if !cut.Truncated || !reflect.DeepEqual(briefs(cut), []string{"a@1.0.0 -/prod - - -"}) ||
		!reflect.DeepEqual(patchedColumn(cut), []string{""}) {
		t.Errorf("past the cap: truncated %v, %q, patched %q, want a truncated with patched NULL",
			cut.Truncated, briefs(cut), patchedColumn(cut))
	}
}

// TestDevEnginesExactPreReleaseAlternatives: node-semver reads an alternative that is an exact
// version with a pre-release as a comparator with no operator, equality by compareMain and
// comparePre, so a union of them is decided as an exact devEngines version is: a pin one
// alternative equals is listed and checked, one none equals is refused as a mismatch, and a
// union with an alternative the table does not read stays unchecked.
func TestDevEnginesExactPreReleaseAlternatives(t *testing.T) {
	manifest := func(pin, versionRange string) []byte {
		return []byte(`{"packageManager": "yarn@` + pin + `", "devEngines": {"packageManager": {"name": "yarn", "version": "` +
			versionRange + `"}}}`)
	}
	for _, versionRange := range []string{"4.10.3-rc.1 || 4.10.3-rc.2", "4.10.3-rc.2 ||  v4.10.3-rc.1+build", "^3 || 4.10.3-rc.1"} {
		if got := parseManifest(manifest("4.10.3-rc.1", versionRange)); got.EnginesUnchecked || len(got.Entries) != 1 {
			t.Errorf("%q: %+v, want the pin listed and checked", versionRange, got)
		}
	}
	if got := parseManifest(manifest("4.10.3-rc.3", "4.10.3-rc.1 || 4.10.3-rc.2")); got.EnginesUnchecked || len(got.Entries) != 0 {
		t.Errorf("a pin no alternative equals: %+v, want it refused", got)
	}
	if got := parseManifest(manifest("4.10.3-rc.1", "4.10.3-rc.1 || <5")); !got.EnginesUnchecked {
		t.Errorf("an alternative not read: %+v, want unchecked", got)
	}
}

// TestAYAMLNodeStartJsYAMLRefusesIsUnmodeled: no YAML node starts with `,`, `]`, `}`, `%`, `@`
// or a backtick (readPlainScalar at 3.14.1 and 4.1.0), so a key, a value, a sequence item or an
// explicit key starting with one, in a part of the file the scanner does not otherwise read,
// makes pnpm-lock.yaml, .yarn-state.yml and .modules.yaml unmodeled at that line, and lists
// nothing.
func TestAYAMLNodeStartJsYAMLRefusesIsUnmodeled(t *testing.T) {
	integrity := "sha512-" + strings.Repeat("A", 86) + "=="
	pnpm := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n    resolution: {integrity: " +
		integrity + "}\n"
	for _, tail := range []string{"extra: @bad\n", "extra: `bad\n", "extra: ,bad\n", "extra: ]bad\n",
		"extra: }bad\n", "extra: %bad\n", "extra:\n  @bad: 1\n", "extra:\n  - @bad\n"} {
		if got := parsePnpm([]byte(pnpm + tail)); !unmodeled(got) || got.ErrorLine != 5 &&
			got.ErrorLine != 6 {
			t.Errorf("pnpm %q: %+v, want unmodeled", tail, got)
		}
	}
	state := "__metadata:\n  version: 1\n\"foo@npm:1.0.0\":\n  locations:\n    - node_modules/foo\n"
	for tail, line := range map[string]int{"  extra: @bad\n": 6, "  aliases:\n    - @bad\n": 7,
		"  bin:\n    @bad: 1\n": 7} {
		if got := parseYarnState([]byte(state + tail)); !unmodeled(got) || got.ErrorLine != line {
			t.Errorf(".yarn-state.yml %q: %+v, want unmodeled at line %d", tail, got, line)
		}
	}
	modules := "layoutVersion: 5\nextra:\n  ? @bad\n  : 1\nskipped:\n  - fsevents@2.3.3\n"
	if got := parsePnpmModules([]byte(modules)); !got.FormUnmodeled || got.Malformed ||
		got.ErrorLine != 3 || len(got.SkippedKeys) != 0 {
		t.Errorf(".modules.yaml explicit @ key: %+v, want unmodeled at line 3", got)
	}
}

// TestAPnpmInlineResolutionRepeatIsCheckedWhereItIsNotRead: js-yaml refuses a key repeated in any
// flow mapping, so an inline resolution the scanner does not read, past the record cap or in an
// entry whose value it does not model, is still checked, and a repeat is malformed rather than
// truncated or unmodeled.
func TestAPnpmInlineResolutionRepeatIsCheckedWhereItIsNotRead(t *testing.T) {
	integrity := "sha512-" + strings.Repeat("A", 86) + "=="
	var data strings.Builder
	data.WriteString("lockfileVersion: '9.0'\npackages:\n")
	for index := 0; index <= maxRecordsPerFile+1; index++ {
		fmt.Fprintf(&data, "  p%d@1.0.0:\n    resolution: {integrity: %s}\n", index, integrity)
	}
	data.WriteString("  last@1.0.0:\n    resolution: {integrity: " + integrity + ", integrity: " +
		integrity + "}\n")
	line := 2 + 2*(maxRecordsPerFile+2) + 2
	if got := parsePnpm([]byte(data.String())); !got.Malformed || got.ErrorLine != line ||
		len(got.Entries) != 0 {
		t.Errorf("past the record cap: malformed %v, truncated %v, line %d, %d entries, want malformed at line %d",
			got.Malformed, got.Truncated, got.ErrorLine, len(got.Entries), line)
	}
	opaque := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n   bar:\n    resolution: {a: 1, a: 2}\n"
	if got := parsePnpm([]byte(opaque)); !got.Malformed || got.ErrorLine != 5 {
		t.Errorf("an opaque entry: %+v, want malformed at line 5", got)
	}
}

// TestDevEnginesUnionWithAnyVersionRefusesAPreRelease: node-semver's Range reduces a union with an
// alternative that is any version, `*`, `x`, an empty alternative, an x first part with any
// operator or `>=0.0.0`, to that alternative, which no pre-release satisfies without
// includePrerelease, as Corepack calls satisfies, so a pre-release pin an exact alternative
// equals is refused, while a release pin is checked and listed.
func TestDevEnginesUnionWithAnyVersionRefusesAPreRelease(t *testing.T) {
	manifest := func(pin, versionRange string) []byte {
		return []byte(`{"packageManager": "yarn@` + pin + `", "devEngines": {"packageManager": {"name": "yarn", "version": "` +
			versionRange + `"}}}`)
	}
	for _, versionRange := range []string{"1.0.0-rc.1 || *", "* || 1.0.0-rc.1", "1.0.0-rc.1 || x",
		"1.0.0-rc.1 ||", "1.0.0-rc.1 || ^x", "1.0.0-rc.1 || >=0.0.0", "1.0.0-rc.1 || >=0", "1.0.0-rc.1 || >=0.x"} {
		if got := parseManifest(manifest("1.0.0-rc.1", versionRange)); got.EnginesUnchecked ||
			len(got.Entries) != 0 || got.Dropped != 1 {
			t.Errorf("%q: %+v, want the pin refused and counted", versionRange, got)
		}
		if got := parseManifest(manifest("1.0.0", versionRange)); got.EnginesUnchecked || len(got.Entries) != 1 {
			t.Errorf("%q with a release: %+v, want the pin listed and checked", versionRange, got)
		}
	}
	if got := parseManifest(manifest("1.0.0-rc.1", "1.0.0-rc.1 || >=0.1.0")); got.EnginesUnchecked ||
		len(got.Entries) != 1 {
		t.Errorf("no alternative is any version: %+v, want the pin listed and checked", got)
	}
}

// TestBerryRecordCapLeavesPatchUnknown: js-yaml with `json: true` keeps the last entry of a
// repeated Berry header, and the record cap stops the read of headers, so an entry past it can
// replace a kept one with an unpatched locator. A file the cap cut short gives no entry a known
// `patched`, as npm's does, and the same entry in a file read in full reads 1.
func TestBerryRecordCapLeavesPatchUnknown(t *testing.T) {
	locator := "a@patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch::version=1.0.0&hash=abc"
	build := func(fillers int) string {
		var data strings.Builder
		data.WriteString("__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"" +
			locator + "\"\n")
		for index := range fillers {
			fmt.Fprintf(&data, "\n\"p%d@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"p%d@npm:1.0.0\"\n", index, index)
		}
		data.WriteString("\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n")
		return data.String()
	}
	full := parseYarn([]byte(build(0)))
	if full.Truncated || !reflect.DeepEqual(patchedColumn(full), []string{"0"}) {
		t.Errorf("read in full: truncated %v, patched %q, want the last a with patched 0",
			full.Truncated, patchedColumn(full))
	}
	one := "__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"" + locator + "\"\n"
	if got := parseYarn([]byte(one)); !reflect.DeepEqual(patchedColumn(got), []string{"1"}) {
		t.Errorf("one entry: patched %q, want 1", patchedColumn(got))
	}
	cut := parseYarn([]byte(build(maxRecordsPerFile)))
	if !cut.Truncated || len(cut.Entries) == 0 || cut.Entries[0].Name != "a" || cut.Entries[0].Patched != "" {
		t.Errorf("past the cap: truncated %v, first %+v, want a truncated result with a's patched NULL",
			cut.Truncated, cut.Entries[:min(1, len(cut.Entries))])
	}
}

// TestBerryLinesPastTheRecordCapAreChecked: js-yaml refuses a whole Berry yarn.lock for a line
// past the record cap as for one before it, so the entries past the cap are still checked and
// such a file is malformed, with nothing listed, while a valid one reads truncated.
func TestBerryLinesPastTheRecordCapAreChecked(t *testing.T) {
	build := func(tail string) string {
		var data strings.Builder
		data.WriteString("__metadata:\n  version: 8\n")
		for index := range maxRecordsPerFile + 2 {
			fmt.Fprintf(&data, "\n\"p%d@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"p%d@npm:1.0.0\"\n", index, index)
		}
		data.WriteString("\n\"overflow@npm:1.0.0\":\n  version: 1.0.0\n" + tail)
		return data.String()
	}
	lines := 3 + (maxRecordsPerFile+2)*4 + 3
	for name, testCase := range map[string]struct {
		tail                 string
		malformed, unmodeled bool
	}{
		"field with no colon":          {"  notamapping\n", true, false},
		"bad escape":                   {"  resolution: \"\\q\"\n", true, false},
		"dependency with no colon":     {"  dependencies:\n    a: \"npm:1.0.0\"\n    b\n", true, false},
		"version with no value":        {"  resolution:\n", false, true},
		"quoted value that never ends": {"  resolution: \"overflow@npm:1.0.0\n", true, false},
		"valid entry":                  {"  resolution: \"overflow@npm:1.0.0\"\n", false, false},
	} {
		result := parseYarn([]byte(build(testCase.tail)))
		switch {
		case testCase.malformed:
			// Each refusal is checked past the cap, and only a bad escape is malformed.
			refused := unmodeled(result)
			if name == "bad escape" {
				refused = result.Malformed && len(result.Entries) == 0
			}
			if !refused || result.ErrorLine < lines {
				t.Errorf("%s: %+v at line %d with %d entries, want refused past line %d",
					name, result.Malformed, result.ErrorLine, len(result.Entries), lines)
			}
		case testCase.unmodeled:
			if !unmodeled(result) || result.ErrorLine != lines {
				t.Errorf("%s: %v at line %d, want unmodeled at line %d", name, result.FormUnmodeled,
					result.ErrorLine, lines)
			}
		default:
			if result.Malformed || result.FormUnmodeled || !result.Truncated || len(result.Entries) == 0 {
				t.Errorf("%s: malformed %v, unmodeled %v, truncated %v, %d entries, want truncated rows",
					name, result.Malformed, result.FormUnmodeled, result.Truncated, len(result.Entries))
			}
		}
	}
}

// TestBerryFlowFormsJsYamlReadsAreUnmodeled: js-yaml 3.14.1 reads an explicit `?` key in a flow
// collection (readFlowCollection in loader.js), and Berry never writes one, so a Berry yarn.lock
// with one is not modeled. A flow collection still open at
// the line's end, and a quoted scalar too, stay malformed.
func TestBerryFlowFormsJsYamlReadsAreUnmodeled(t *testing.T) {
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for _, line := range []string{"  extra: {? a: 1}\n", "  extra: {? a}\n", "  extra: [? a]\n"} {
		if got := parseYarn([]byte(berry + line)); !unmodeled(got) || got.ErrorLine != 7 {
			t.Errorf("%q: %+v, want unmodeled at line 7", line, got)
		}
	}
	for _, line := range []string{"  extra: {a: 1\n", "  extra: \"abc\n", "  extra: {a: 1, #c\n"} {
		if got := parseYarn([]byte(berry + line + "    b: 2}\n")); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled", line, got)
		}
	}
}

// TestABerryEntryOrMetadataAsAFlowCollectionIsUnmodeled: js-yaml 3.14.1 reads a flow mapping or a
// sequence as a header's or `__metadata`'s value, on its line or the next (composeNode and
// readFlowCollection in loader.js), and Berry installs from the object it gets (setupResolutions
// in Project.ts at @yarnpkg/cli/4.9.2), but never writes one, so the file is not modeled.
func TestABerryEntryOrMetadataAsAFlowCollectionIsUnmodeled(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	entry := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	flow := `{version: "1.0.0", resolution: "a@npm:1.0.0", linkType: "hard"}`
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"entry next line":       {metadata + "\"a@npm:^1\":\n  " + flow + "\n", 5},
		"entry same line":       {metadata + "\"a@npm:^1\": " + flow + "\n", 4},
		"entry same line, note": {metadata + "\"a@npm:^1\": " + flow + " # note\n", 4},
		"entry sequence":        {metadata + "\"a@npm:^1\":\n  - a\n", 5},
		"metadata next line":    {"__metadata:\n  {version: 8}\n\n" + entry, 2},
		"metadata sequence":     {"__metadata:\n  - 8\n\n" + entry, 2},
		"metadata same line":    {"__metadata: {version: 8}\n\n" + entry, 1},
		"quoted metadata":       {"\"__metadata\": {version: 8}\n\n" + entry, 1},
		"later metadata":        {metadata + entry + "\n__metadata: {version: 8}\n", 8},
	} {
		if got := parseYarn([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
	// An item js-yaml refuses as the first line under a header stays malformed.
	if got := parseYarn([]byte(metadata + "\"a@npm:^1\":\n  - a: b: c\n")); !got.FormUnmodeled {
		t.Errorf("a refused item: %+v, want unmodeled", got)
	}
}

// TestABerryFieldValueYarnThrowsForIsUnmodeled: setupResolutions in Project.ts at
// @yarnpkg/cli/4.9.2 passes `resolution` to parseLocator, calls `linkType.toUpperCase()` and, with
// a cacheKey, `checksum.includes`, which throw for the array, the object or the null js-yaml 3.14.1
// reads, so a flow collection as such a value, or no `linkType` value, is not modeled.
func TestABerryFieldValueYarnThrowsForIsUnmodeled(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n\"left@npm:^1\":\n"
	good := "\n\"good@npm:^1\":\n  version: 1.0.0\n  resolution: \"good@npm:1.0.0\"\n  linkType: hard\n"
	for name, entry := range map[string]string{
		"linkType sequence":   "  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  linkType: [hard]\n",
		"linkType mapping":    "  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  linkType: {HARD: true}\n",
		"linkType null":       "  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  linkType:\n",
		"checksum mapping":    "  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  checksum: {a: 1}\n",
		"resolution sequence": "  version: 1.0.0\n  linkType: hard\n  resolution: [left@npm:1.0.0]\n",
		"resolution mapping":  "  version: 1.0.0\n  linkType: hard\n  resolution: {id: x}\n",
		"version sequence":    "  resolution: \"left@npm:1.0.0\"\n  linkType: hard\n  version: [1.0.0]\n",
	} {
		if got := parseYarn([]byte(metadata + entry + good)); !unmodeled(got) || got.ErrorLine != 7 {
			t.Errorf("%s: %+v, want unmodeled at line 7", name, got)
		}
	}
}

// TestABerryColumnZeroSequenceIsUnmodeled: js-yaml 3.14.1 reads a sequence at a column-0 key's own
// column as its value (composeNode), and parseSyml's `json` option keeps the last of a repeated
// key, so a later header or `__metadata` replaces it and Yarn reads the file.
func TestABerryColumnZeroSequenceIsUnmodeled(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	entry := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"header":       {metadata + "\"a@npm:^1\":\n- a\n\n" + entry, 5},
		"metadata":     {"__metadata:\n- a\n\n" + metadata + entry, 2},
		"explicit key": {metadata + "? \"a@npm:^1\"\n:\n- a\n\n" + entry, 6},
	} {
		if got := parseYarn([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
}

// TestABerryScalarHeaderOrMetadataValueIsUnmodeled: js-yaml 3.14.1 reads a scalar on a header's or
// `__metadata`'s line, or as the first line under it, as the key's value, and parseSyml's `json`
// option lets a later repeat of the key replace it, so Yarn can read the file. A line deeper than
// the key after a plain scalar is not modeled, and one after a quoted scalar stays malformed.
func TestABerryScalarHeaderOrMetadataValueIsUnmodeled(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	entry := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"header same line":        {metadata + entry + "\n\"a@npm:^1\": \"ignored\"\n", 9},
		"header next line":        {metadata + entry + "\n\"a@npm:^1\":\n  \"ignored\"\n", 10},
		"header next line, plain": {metadata + "\"a@npm:^1\":\n  ignored\n  more\n\n" + entry, 6},
		"plain, then a field":     {metadata + "\"a@npm:^1\":\n  version 1.0.0\n  resolution: \"a@npm:1.0.0\"\n", 6},
		"plain, comment":          {metadata + "\"a@npm:^1\":\n  ignored # note\n  more\n", 6},
		"metadata same line":      {"__metadata: \"ignored\"\n" + metadata + entry, 1},
		"metadata next line":      {"__metadata:\n  \"ignored\"\n" + metadata + entry, 2},
		"at the end":              {metadata + entry + "\n\"b@npm:^1\":\n  ignored\n", 10},
	} {
		if got := parseYarn([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
	for name, data := range map[string]string{
		"quoted, then deeper": metadata + "\"a@npm:^1\":\n  \"ignored\"\n  version: 1.0.0\n",
	} {
		if got := parseYarn([]byte(data)); !unmodeled(got) {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
}

// TestABerryVerdictIsHeldWithItsMapping: parseSyml loads with js-yaml's `json` option, which keeps
// the last mapping of a repeated header, and setupResolutions reads only that one (Project.ts at
// @yarnpkg/cli/4.9.2). A form the scan does not model on a mapping a later repeat replaces is
// never read, so the file lists the kept mapping, and the same form on the kept mapping is not
// modeled at its line.
func TestABerryVerdictIsHeldWithItsMapping(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	good := "\"a@npm:^1\":\n  version: 3.0.0\n  resolution: \"a@npm:3.0.0\"\n  linkType: hard\n"
	for name, testCase := range map[string]struct {
		bad  string
		line int
	}{
		"a resolution outside the descriptor form": {"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: nope\n  linkType: hard\n", 6},
		"a flow linkType":                          {"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: [hard]\n", 7},
		"an empty version":                         {"\"a@npm:^1\":\n  version:\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n", 5},
		"a flow dependencies map":                  {"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  dependencies: {b: \"npm:1\"}\n  linkType: hard\n", 7},
		"an empty dependency range":                {"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  dependencies:\n    b:\n  linkType: hard\n", 8},
		"a scalar header value":                    {"\"a@npm:^1\": x\n", 4},
		"a scalar header value on the next line":   {"\"a@npm:^1\":\n  \"x\"\n", 5},
	} {
		replaced := metadata + testCase.bad + "\n" + good
		if got := parseYarn([]byte(replaced)); got.Malformed || got.FormUnmodeled || len(got.Entries) != 1 ||
			got.Entries[0].Version != "3.0.0" {
			t.Errorf("%s, replaced: %+v, want a@3.0.0 listed", name, got)
		}
		kept := metadata + good + "\n" + testCase.bad
		line := testCase.line + strings.Count(good, "\n") + 1
		if got := parseYarn([]byte(kept)); !unmodeled(got) || got.ErrorLine != line {
			t.Errorf("%s, kept: %+v, want unmodeled at line %d", name, got, line)
		}
	}
}

// TestABerrySameLineHeaderValueKeysTheHeaderAsWritten: a quoted header with a value on its line
// is keyed as js-yaml 3.14.1 decodes it once, so `" a@npm:^1 "` and `"'a@npm:^1'"` are other keys
// than `a@npm:^1`, which setupResolutions reads as their own entries (Project.ts at
// @yarnpkg/cli/4.9.2), and a later `"a@npm:^1":` mapping does not replace them.
func TestABerrySameLineHeaderValueKeysTheHeaderAsWritten(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	later := "\n\"a@npm:^1\":\n  version: 2.0.0\n  resolution: \"a@npm:2.0.0\"\n  linkType: hard\n"
	for name, header := range map[string]string{
		"padded":        `" a@npm:^1 ": {version: "9.9.9", resolution: "evil@npm:9.9.9", linkType: hard}`,
		"inner single":  `"'a@npm:^1'": {version: "9.9.9", resolution: "evil@npm:9.9.9", linkType: hard}`,
		"inner double":  `"\"a@npm:^1\"": "x"`,
		"single, inner": `'"a@npm:^1"': "x"`,
	} {
		if got := parseYarn([]byte(metadata + header + "\n" + later)); !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf("%s: %+v, want unmodeled at line 4", name, got)
		}
	}
}

// TestABerrySameLineHeaderValueKeepsItsPlace: a repeated key keeps the place its first mapping took
// in the object js-yaml 3.14.1 builds, and setupResolutions maps each descriptor in that order
// (Project.ts at @yarnpkg/cli/4.9.2), so when the first mapping has a value on the header's line,
// a header between the two that shares a descriptor still owns it.
func TestABerrySameLineHeaderValueKeepsItsPlace(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n" +
		"\"a@npm:^1, shared@npm:^1\": \"x\"\n\n" +
		"\"b@npm:^1, shared@npm:^1\":\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n  linkType: hard\n\n" +
		"\"a@npm:^1, shared@npm:^1\":\n  version: 2.0.0\n  resolution: \"a@npm:2.0.0\"\n  linkType: hard\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    shared: \"npm:^1\"\n  linkType: soft\n"
	result := parseYarn([]byte(data))
	if result.Malformed || result.FormUnmodeled || result.Undecided {
		t.Fatalf("got %+v, want a complete read", result)
	}
	want := map[string]string{"a": relationshipIndirect, "b": relationshipDirectRoot}
	got := map[string]string{}
	for _, entry := range result.Entries {
		got[entry.Name] = entry.Relationship
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("relationships = %q, want %q", got, want)
	}
}

// TestABerryPlainScalarContinuationIsUnmodeled: js-yaml 3.14.1 and 4.1.0 read a line deeper than
// a key whose value is a plain scalar, on the key's line or as the first line under it, as more of
// that scalar, quotes, escapes, indicators and a tab after spaces included, until a `: ` or a ` #`
// ends it, and refuse what follows the end (readPlainScalar). stringifySyml never folds a scalar,
// so any such line, read or refused, makes the file not modeled at that line, and nothing is
// listed.
func TestABerryPlainScalarContinuationIsUnmodeled(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	fields := "  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	next := "\"b@npm:^1\":\n  version: 2.0.0\n  resolution: \"b@npm:2.0.0\"\n  linkType: hard\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"bad escape under a header":  {metadata + "\"a@npm:^1\":\n  foo\n  \"\\q\"\n\"a@npm:^1\":\n" + fields, 6},
		"indicator under a header":   {metadata + "\"a@npm:^1\":\n  foo\n  @bar\n", 6},
		"open quote under a header":  {metadata + "\"a@npm:^1\":\n  foo\n  \"unclosed\n", 6},
		"space, tab under a header":  {metadata + "\"a@npm:^1\":\n  foo\n \tbar\n", 6},
		"separator under a header":   {metadata + "\"a@npm:^1\":\n  foo\n  @bar: baz\n", 6},
		"comment in quotes":          {metadata + "\"a@npm:^1\":\n  foo\n  \"bar # a: b\"\n\"a@npm:^1\":\n" + fields, 6},
		"comment line, then deeper":  {metadata + "\"a@npm:^1\":\n  foo\n# note\n  bar\n", 7},
		"under __metadata":           {"__metadata:\n  foo\n  bar\n" + metadata + "\"a@npm:^1\":\n" + fields, 3},
		"bad escape in dependencies": {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n    \"\\q\"\n", 10},
		"indicator in dependencies":  {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n    @bar\n", 10},
		"space, tab in dependencies": {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n   \tbar\n", 10},
		"open quote in dependencies": {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n    \"x\n", 10},
		"separator in dependencies":  {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n    \"a: b\"\n", 10},
		"plain in dependencies":      {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n    bar\n", 10},
		"after a blank line":         {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n\n    bar\n", 11},
		"three spaces":               {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n   bar\n", 10},
		"five spaces":                {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo\n     bar\n", 10},
		"after a scalar's comment":   {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    foo # c\n    bar\n", 10},
		"after a field's value":      {metadata + "\"a@npm:^1\":\n  version: 1.0.0\n   ? notkey\n" + fields[17:] + next, 6},
		"a word after a field":       {metadata + "\"a@npm:^1\":\n  version: 1.0.0\n   patched\n" + fields[17:], 6},
		"after a metadata key":       {"__metadata:\n  version: 8\n  cacheKey: abc\n   more\n\n\"a@npm:^1\":\n" + fields, 4},
		"after a dependency range":   {metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    b: npm:^1\n     more\n", 10},
		"a key after a field":        {metadata + "\"a@npm:^1\":\n  version: 1.0.0\n    extra: 1\n" + fields[17:], 6},
	} {
		if got := parseYarn([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line ||
			len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
	// A line deeper than a key whose value is quoted, or a flow collection, is refused.
	for name, data := range map[string]string{
		"after a quoted field":         metadata + "\"a@npm:^1\":\n  version: \"1.0.0\"\n   more\n",
		"after a quoted dependencies":  metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    \"a\"\n    more\n",
		"after a quoted header scalar": metadata + "\"a@npm:^1\":\n  \"ignored\"\n  more\n",
	} {
		if got := parseYarn([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled", name, got)
		}
	}
	// The lines stringifySyml writes after a plain value, at the key's column or above it, are
	// read.
	if got := parseYarn([]byte(metadata + "\"a@npm:^1\":\n" + fields + "  dependencies:\n    b: npm:^1\n  languageName: node\n" + next)); len(got.Entries) != 2 ||
		got.Malformed || got.FormUnmodeled {
		t.Errorf("plain values at their columns: %+v, want a and b listed", got)
	}
}

// TestABerryRootYarnReadsWithoutTheMarkerIsUnmodeled: Berry reads a yarn.lock without Classic's
// marker comment with js-yaml 3.14.1, which decodes `"\x5f_metadata"` to `__metadata`
// (readDoubleQuotedScalar), reads the root mapping at any column, as a flow mapping, after a
// directive or `---` (readDocument), and reads an anchor, an alias or a tag on the root or on
// `__metadata` (composeNode), so a file whose `__metadata` is in such a form is not modeled.
func TestABerryRootYarnReadsWithoutTheMarkerIsUnmodeled(t *testing.T) {
	entry := "\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"escaped flow metadata":    {"\"\\x5f_metadata\": {version: 8}\n\n" + entry, 1},
		"flow root":                {"{\"__metadata\": {\"version\": 8}, \"a@npm:^1\": {\"version\": \"1.0.0\", \"resolution\": \"a@npm:1.0.0\"}}\n", 1},
		"indented root":            {"  __metadata:\n    version: 8\n\n  \"a@npm:^1\":\n    version: 1.0.0\n    resolution: \"a@npm:1.0.0\"\n", 1},
		"indented after a note":    {"# note\n\n __metadata:\n   version: 8\n", 3},
		"document start":           {"---\n  __metadata:\n    version: 8\n", 1},
		"marker and flow root":     {"--- {__metadata: {version: 8}}\n", 1},
		"directive":                {"%YAML 1.2\n---\n  __metadata:\n    version: 8\n", 1},
		"tab-led flow root":        {"\t{__metadata: {version: 8}}\n", 1},
		"anchored root":            {"&r\n  __metadata:\n    version: 8\n", 1},
		"tagged root":              {"!!map\n  __metadata:\n    version: 8\n", 1},
		"anchored flow root":       {"&r {__metadata: {version: 8}}\n", 1},
		"anchored metadata":        {"__metadata: &m\n  version: 8\n\n" + entry, 1},
		"tagged metadata":          {"__metadata: !!map\n  version: 8\n\n" + entry, 1},
		"aliased metadata":         {"a: &m\n  version: 8\n__metadata: *m\n", 3},
		"tab-led escaped metadata": {entry + "\t\"\\x5f_metadata\": {version: 8}\n", 5},
		"later anchored metadata":  {entry + "&k __metadata:\n  version: 8\n", 5},
		"later tagged metadata":    {entry + "!!str __metadata:\n  version: 8\n", 5},
		"later flow-sequence key":  {entry + "[__metadata]:\n  version: 8\n", 5},
		"flow-sequence key first":  {"[__metadata]:\n  version: 8\n" + entry, 1},
	} {
		if got := parseYarn([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
	if got := parseYarn([]byte("\"\\x5f_metadata\":\n  version: 8\n\n" + entry)); len(got.Entries) != 1 ||
		got.Malformed || got.FormUnmodeled {
		t.Errorf("escaped block metadata: %+v, want a listed", got)
	}
}

// TestAnIndentedPnpmRootIsUnmodeled: js-yaml 4.1.0 reads a document's root mapping at the column
// of its first line (readDocument), and pnpm 11 hands it each of a two-document file's documents
// apart (yamlDocuments.ts at v11.29.0), so an indented lockfile document is read, not skipped,
// and a document that starts with a sequence item is a root sequence, not a missing version.
func TestAnIndentedPnpmRootIsUnmodeled(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      hook:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  hook@1.0.0:\n    resolution: {integrity: " + integrityA + "}\nsnapshots:\n  hook@1.0.0: {}\n---\n"
	main := "  lockfileVersion: '9.0'\n  packages:\n    a@1.0.0:\n      resolution: {integrity: " + integrityB +
		"}\n  snapshots:\n    a@1.0.0: {}\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"main document": {setup + main, 15},
		"one document":  {main, 1},
		"after a note":  {"# note\n" + main, 2},
		"sequence root": {"- lockfileVersion: '9.0'\n", 1},
		"bare dash":     {"# note\n-\n  lockfileVersion: '9.0'\n", 2},
		"main sequence": {setup + "- lockfileVersion: '9.0'\n", 15},
	} {
		if got := parsePnpm([]byte(testCase.data)); !unmodeled(got) || got.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, testCase.line)
		}
	}
}

// TestAnIndentedYarnStateRootIsUnmodeled: js-yaml 3.14.1 reads the root mapping of
// .yarn-state.yml at the column of its first line (readDocument), so an indented file is read,
// not malformed.
func TestAnIndentedYarnStateRootIsUnmodeled(t *testing.T) {
	state := "  __metadata:\n    version: 1\n  \"a@npm:1.0.0\":\n    locations:\n      - \"node_modules/a\"\n"
	if got := parseYarnState([]byte(state)); !unmodeled(got) || got.ErrorLine != 1 {
		t.Errorf("indented: %+v, want unmodeled at line 1", got)
	}
	if got := parseYarnState([]byte("# note\n\n" + state)); !unmodeled(got) || got.ErrorLine != 3 {
		t.Errorf("indented after a note: %+v, want unmodeled at line 3", got)
	}
}

// TestABerryAnchorAliasOrTagIsUnmodeled: js-yaml 3.14.1, which Berry's parseSyml reads a yarn.lock
// with, reads an anchor, an alias and a failsafe tag (readAnchorProperty, readAlias,
// readTagProperty), and stringifySyml writes none, so a file with one is not modeled, as in pnpm's
// files, while a quoted scalar left open after one stays malformed. An alias to no anchor, which
// js-yaml refuses, is not modeled either, as the scanner keeps no anchor names.
func TestABerryAnchorAliasOrTagIsUnmodeled(t *testing.T) {
	entry := "__metadata:\n  version: 8\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	for name, line := range map[string]string{
		"anchor":         "  languageName: &n node\n",
		"alias":          "  languageName: *n\n",
		"tag":            "  languageName: !!str node\n",
		"tag in a flow":  "  bin: {a: !!str b}\n",
		"anchored entry": "  dependencies: &d\n",
	} {
		if got := parseYarn([]byte(entry + line)); !unmodeled(got) || got.ErrorLine != 7 {
			t.Errorf("%s: %+v, want unmodeled at line 7", name, got)
		}
	}
	if got := parseYarn([]byte(entry + "  languageName: !!str \"node\n")); !got.FormUnmodeled {
		t.Errorf("open quote after a tag: %+v, want unmodeled", got)
	}
}

// TestABerryFlowKeyNeedsWhiteSpaceAfterItsColon: js-yaml 3.14.1 reads a flow collection as a block
// mapping key, as `[object Object]` (storeMappingPair), which is not modeled, and refuses one with
// no white space after its `:` ("a whitespace character is expected after the key-value
// separator" in readBlockMapping), which is malformed.
func TestABerryFlowKeyNeedsWhiteSpaceAfterItsColon(t *testing.T) {
	metadata := "__metadata:\n  version: 8\n\n"
	for _, line := range []string{"{a: 1}: b\n", "{a: 1} :\tb\n", "[a]:\n"} {
		if got := parseYarn([]byte(metadata + line)); !unmodeled(got) || got.ErrorLine != 4 {
			t.Errorf("%q: %+v, want unmodeled at line 4", line, got)
		}
	}
	for _, line := range []string{"{a: 1}:b\n", "[a]:b\n"} {
		if got := parseYarn([]byte(metadata + line)); !got.FormUnmodeled || got.ErrorLine != 4 {
			t.Errorf("%q: %+v, want unmodeled at line 4", line, got)
		}
	}
}

// TestNPMRecordCapLeavesARefusalProvisional: JSON.parse keeps the last occurrence of a repeated
// key, and the form check compares the first maxRecordsPerFile keys of `packages`, so a project
// entry the table does not model before the record cap, such as one with a lone surrogate escape,
// can be replaced by one past it. The file cut short is truncated with the entries read listed,
// the same entry in a file read in full is not modeled, and so is a repeat the check compares.
func TestNPMRecordCapLeavesARefusalProvisional(t *testing.T) {
	build := func(fillers int, last string) string {
		var data strings.Builder
		data.WriteString(`{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}, "": {"description": "\ud800"}`)
		for index := range fillers {
			data.WriteString(`,"node_modules/p` + strconv.Itoa(index) + `": {}`)
		}
		data.WriteString(last + `}}`)
		return data.String()
	}
	if full := parseNPM([]byte(build(0, ""))); !unmodeled(full) {
		t.Errorf("read in full: %+v, want not modeled", full)
	}
	if full := parseNPM([]byte(build(0, `, "": {}`))); !unmodeled(full) {
		t.Errorf("read in full, a repeated root: %+v, want not modeled", full)
	}
	cut := parseNPM([]byte(build(maxRecordsPerFile, `, "": {}`)))
	if cut.Malformed || cut.FormUnmodeled || !cut.Truncated || !reflect.DeepEqual(briefs(cut), []string{"a@1.0.0 -/prod - - -"}) {
		t.Errorf("past the cap: %+v, want a listed and the file truncated", cut)
	}
}

// TestPnpmSetupPatchMarkIsWithheld: pnpm 11 installs a setup document's packages without a patch
// step (installConfigDeps.ts at v11.29.0), so a `patched: true` or a patch hash on a setup
// package, which pnpm does not write, gives `patched` NULL rather than 1.
func TestPnpmSetupPatchMarkIsWithheld(t *testing.T) {
	head := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      foo:\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n"
	resolution := "    resolution: {integrity: 'sha512-H0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1MChgxl" +
		"K/CNVgJSql50IQVG82n7u86MEs/HlXsmUv6adQ=='}\n"
	tail := "---\nlockfileVersion: '9.0'\n"
	for name, test := range map[string]struct{ data, want string }{
		"patched true": {head + "  foo@1.0.0:\n" + resolution + "    patched: true\nsnapshots:\n" +
			"  foo@1.0.0: {}\n" + tail, ""},
		"unpatched": {head + "  foo@1.0.0:\n" + resolution + "snapshots:\n  foo@1.0.0: {}\n" + tail,
			patchedNo},
	} {
		result := parsePnpm([]byte(test.data))
		if len(result.Entries) != 1 || result.Entries[0].Patched != test.want {
			t.Errorf("%s: %+v, want one entry with patched %q", name, result, test.want)
		}
	}
}

// TestABerryLockWithClassicsMarkerIsUnmodeled: Berry's parseSyml reads a file whose leading
// comments end in `# yarn lockfile v1` with its own grammar instead of js-yaml (LEGACY_REGEXP in
// syml.ts at @yarnpkg/cli/4.9.2), which refuses `'1.0.0'` and `{}` and reads a comma-separated
// quoted header, so a Berry yarn.lock with that comment is js_lockfile_form_unmodeled at its line.
// A marker after a blank line, after a byte order mark or with text after `v1` leaves js-yaml in
// charge, and the file is read. A marker after a leading comment that ends at a lone CR, a U+2028
// or a U+2029 is unmodeled too, whichever reader Yarn picks.
func TestABerryLockWithClassicsMarkerIsUnmodeled(t *testing.T) {
	entry := "\"a@npm:^1.0.0\":\n  version: '1.0.0'\n  resolution: \"a@npm:1.0.0\"\n" +
		"  languageName: node\n  linkType: hard\n"
	body := "__metadata:\n  version: 8\n\n" + entry
	pair := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\", \"b@npm:^1.0.0\":\n  version: 1.0.0\n" +
		"  resolution: \"a@npm:1.0.0\"\n  languageName: node\n  linkType: hard\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"marker first":         {"# yarn lockfile v1\n" + body, 1},
		"marker, quoted pair":  {"# yarn lockfile v1\n" + pair, 1},
		"after a comment":      {"# generated\n# yarn lockfile v1\n" + body, 2},
		"CR LF":                {"# note\r\n# yarn lockfile v1\r\n" + body, 2},
		"upper case and tabs":  {"#\tYARN  Lockfile\tV1\n" + body, 1},
		"white space spans LF": {"#\nyarn lockfile v1\n" + body, 1},
		"after a blank line":   {"# note\n\n# yarn lockfile v1\n" + body, 0},
		"byte order mark":      {"\ufeff# yarn lockfile v1\n" + body, 0},
		"text after v1":        {"# yarn lockfile v1 x\n" + body, 0},
		"v10":                  {"# yarn lockfile v10\n" + body, 0},
		"lone CR before":       {"# note\r# yarn lockfile v1\n" + body, 2},
		"U+2028 before":        {"# note\u2028# yarn lockfile v1\n" + body, 1},
		"U+2029 then a line":   {"# a\n# b\u2029# yarn lockfile v1\n" + body, 2},
		"U+2028, no marker":    {"# note\u2028x\n" + body, 0},
	} {
		result := parseYarn([]byte(test.data))
		switch {
		case test.line > 0 && (!result.FormUnmodeled || result.ErrorLine != test.line ||
			len(result.Entries) != 0):
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
		case test.line == 0 && (result.FormUnmodeled || result.Malformed || len(result.Entries) != 1):
			t.Errorf("%s: %+v, want one entry", name, result)
		}
	}
}

// TestABerryVersionYarnDoesNotCheckIsUnmodeled: Berry reads `__metadata.version` without checking
// it, and an empty `__metadata` without reading the entries (setupResolutions in Project.ts at
// @yarnpkg/cli/4.9.2), so a version that is a flow collection, no number or missing, and an empty
// `__metadata`, are js_lockfile_form_unmodeled at the version's or `__metadata`'s line, not
// malformed.
func TestABerryVersionYarnDoesNotCheckIsUnmodeled(t *testing.T) {
	entry := "\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n" +
		"  languageName: node\n  linkType: hard\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"flow sequence":  {"__metadata:\n  version: [8]\n" + entry, 2},
		"flow mapping":   {"__metadata:\n  version: {}\n" + entry, 2},
		"no number":      {"__metadata:\n  version: abc\n" + entry, 2},
		"no version":     {"__metadata:\n  cacheKey: 10c0\n" + entry, 1},
		"empty metadata": {"__metadata:\n" + entry, 1},
	} {
		if result := parseYarn([]byte(test.data)); !unmodeled(result) || result.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
		}
	}
}

// TestABerryExplicitKeyAfterAColonIsUndecided: js-yaml 3.14.1, which Berry reads a yarn.lock
// with, reads `extra: ? ignored` as a null value followed by an explicit key in the same mapping,
// so a `?` before a space, a tab or the line's end after a key's colon is
// js_lockfile_tab_ambiguous at its line like other explicit keys the table does not read, not
// malformed. `- ? x` after a colon, which js-yaml refuses, stays malformed.
func TestABerryExplicitKeyAfterAColonIsUndecided(t *testing.T) {
	entry := "\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	for name, test := range map[string]struct {
		data      string
		undecided int
		malformed int
	}{
		"metadata field":   {"__metadata:\n  version: 8\n  extra: ? ignored\n" + entry, 3, 0},
		"tab after ?":      {"__metadata:\n  version: 8\n  extra: ?\tignored\n" + entry, 3, 0},
		"? alone":          {"__metadata:\n  version: 8\n  extra: ?\n" + entry, 3, 0},
		"entry field":      {"__metadata:\n  version: 8\n" + entry + "  languageName: ? node\n", 8, 0},
		"dash then ?":      {"__metadata:\n  version: 8\n  extra: - ? x\n" + entry, 0, 3},
		"bad escape":       {"__metadata:\n  version: 8\n  extra: \"\\q\"\n" + entry, 0, -3},
		"? inside a value": {"__metadata:\n  version: 8\n  extra: a?b\n" + entry, 0, 0},
	} {
		result := parseYarn([]byte(test.data))
		switch {
		case test.undecided > 0 && (!result.Undecided || result.ErrorLine != test.undecided ||
			result.Malformed || len(result.Entries) != 0):
			t.Errorf("%s: %+v, want undecided at line %d", name, result, test.undecided)
		case test.malformed > 0 && (!unmodeled(result) || result.ErrorLine != test.malformed):
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.malformed)
		case test.malformed < 0 && (!result.Malformed || result.ErrorLine != -test.malformed):
			t.Errorf("%s: %+v, want malformed at line %d", name, result, -test.malformed)
		case test.undecided == 0 && test.malformed == 0 && (result.Undecided || result.Malformed ||
			result.FormUnmodeled || len(result.Entries) != 1):
			t.Errorf("%s: %+v, want one entry", name, result)
		}
	}
}

// TestBerryFormsTheScanDoesNotConfirmAreUnmodeled: js-yaml 3.14.1, which Yarn 4.9.2 bundles,
// reads a second mapping entry on a line after a quoted scalar or a flow collection closes
// (readBlockMapping has no same-line check there), `? key` after a key's colon, and a tagged flow
// key, so a Berry yarn.lock with one, or a file with no Classic marker that the Classic reader
// refuses, is not modeled rather than malformed. Only a bad escape stays malformed.
func TestBerryFormsTheScanDoesNotConfirmAreUnmodeled(t *testing.T) {
	entry := "\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  languageName: node\n" +
		"  linkType: hard\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"second entry after a quoted value": {"__metadata:\n  version: 8\n\"a@npm:1.0.0\":\n" +
			"  version: \"1.0.0\" resolution: \"a@npm:1.0.0\"\n  languageName: node\n  linkType: hard\n", 4},
		"second entry after a flow value": {"__metadata:\n  version: 8\n\"a@npm:1.0.0\":\n" +
			"  extra: {} version: \"1.0.0\"\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n", 4},
		"__metadata after a quoted header value": {"\"a@npm:1.0.0\": \"x\" __metadata:\n  version: 8\n" + entry, 0},
		"__metadata after a flow header value":   {"\"a@npm:1.0.0\": {} __metadata:\n  version: 8\n" + entry, 0},
		"explicit __metadata after a colon":      {"\"a@npm:1.0.0\": ? __metadata\n:\n  version: 8\n" + entry, 0},
		"tagged flow __metadata key":             {entry + "[!!str __metadata]:\n  version: 8\n", 0},
		"empty tag flow __metadata key":          {entry + "[! __metadata]:\n  version: 8\n", 0},
	} {
		got := parseYarn([]byte(test.data))
		undecidedEmpty := got.Undecided && len(got.Entries) == 0
		if !unmodeled(got) && !undecidedEmpty || test.line > 0 && got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled or undecided, line %d", name, got, test.line)
		}
	}
	if got := parseYarn([]byte("__metadata:\n  version: 8\n" + entry + "  extra: \"\\q\"\n")); !got.Malformed {
		t.Errorf("a bad escape: %+v, want malformed", got)
	}
}

// TestBerryHeadersAndResolutionsYarnThrowsForAreUnmodeled: setupResolutions in Project.ts at
// @yarnpkg/cli/4.9.2 passes every header part to parseDescriptor and each resolution to
// parseLocator, which throw for a range or reference of `unknown` and for text their pattern does
// not match, such as one with a line terminator, and throws for an entry with no resolution, so
// Yarn reads nothing from such a file, and it is not modeled.
func TestBerryHeadersAndResolutionsYarnThrowsForAreUnmodeled(t *testing.T) {
	workspace := "__metadata:\n  version: 8\n  cacheKey: 10\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
		"  resolution: \"app@workspace:.\"\n  dependencies:\n    left: \"npm:^1.0.0\"\n  languageName: unknown\n" +
		"  linkType: soft\n\n"
	left := func(header, resolution string) string {
		return workspace + header + ":\n  version: 1.0.0\n  resolution: " + resolution +
			"\n  checksum: x\n  languageName: node\n  linkType: hard\n"
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"header part unknown":          {left(`"left@npm:^1.0.0, a@unknown"`, `"left@npm:1.0.0"`), 13},
		"header part with a newline":   {left(`"left@npm:^1.0.0, a@npm:1.0.0\nmore"`, `"left@npm:1.0.0"`), 13},
		"header part with no range":    {left(`"left@npm:^1.0.0, a"`, `"left@npm:1.0.0"`), 13},
		"header trailing comma":        {left(`"left@npm:^1.0.0, "`, `"left@npm:1.0.0"`), 13},
		"header scope with two @":      {left(`"@@s/left@npm:^1.0.0"`, `"left@npm:1.0.0"`), 13},
		"resolution unknown":           {left(`"left@npm:^1.0.0"`, `"left@unknown"`), 15},
		"resolution with a newline":    {left(`"left@npm:^1.0.0"`, `"left@npm:1.0.0\nmore"`), 15},
		"resolution with no reference": {left(`"left@npm:^1.0.0"`, `left`), 15},
		"no resolution": {workspace + "\"left@npm:^1.0.0\":\n  version: 1.0.0\n  linkType: hard\n" +
			"\n\"b@npm:^1\":\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n", 13},
		"no resolution at the end": {workspace + "\"left@npm:^1.0.0\":\n  version: 1.0.0\n  linkType: hard\n", 13},
	} {
		if got := parseYarn([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	// parseSyml keeps the last mapping of a repeated key, so only the mapping Yarn reads must have
	// a resolution, the same key in another spelling included.
	unresolved := workspace + "\"left@npm:^1.0.0\":\n  version: 1.0.0\n  linkType: hard\n\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"replaced":                     {unresolved + left(`"left@npm:^1.0.0"`, `"left@npm:1.0.0"`)[len(workspace):], 0},
		"replaced by a plain header":   {unresolved + left(`left@npm:^1.0.0`, `"left@npm:1.0.0"`)[len(workspace):], 0},
		"a later mapping with none":    {left(`"left@npm:^1.0.0"`, `"left@npm:1.0.0"`) + "\n" + unresolved[len(workspace):], 20},
		"another header after it":      {unresolved + left(`"other@npm:^1.0.0"`, `"other@npm:1.0.0"`)[len(workspace):], 13},
		"replaced, another unresolved": {unresolved + "\"b@npm:^1\":\n  version: 1.0.0\n\n" + left(`"left@npm:^1.0.0"`, `"left@npm:1.0.0"`)[len(workspace):], 17},
	} {
		got := parseYarn([]byte(test.data))
		switch {
		case test.line == 0 && (got.FormUnmodeled || len(got.Entries) != 1):
			t.Errorf("%s: %+v, want left listed", name, got)
		case test.line > 0 && (!unmodeled(got) || got.ErrorLine != test.line):
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	got := parseYarn([]byte(left(`"left@npm:^1.0.0, @s/left@npm:^1.0.0"`, `"left@npm:1.0.0"`)))
	clean(t, got)
	if briefs := briefs(got); !reflect.DeepEqual(briefs, []string{"left@1.0.0 direct_root/- remote - +"}) {
		t.Errorf("a valid header: %q, want left listed", briefs)
	}
}

// TestNPMRootWorkspacePatternsComeBeforeLaterDeclarations: the project entry's workspace patterns
// are read right after its own declarations, as before the declarations moved after the read, so
// a later entry outside node_modules whose declarations spend the name budget cannot turn the link
// to a workspace member into a local package.
func TestNPMRootWorkspacePatternsComeBeforeLaterDeclarations(t *testing.T) {
	var names strings.Builder
	for index := range maxRecordsPerFile {
		if index > 0 {
			names.WriteByte(',')
		}
		fmt.Fprintf(&names, `"n%d":"1"`, index)
	}
	data := `{"lockfileVersion":3,"packages":{` +
		`"":{"name":"app","workspaces":["packages/lib"]},` +
		`"../other":{"version":"1.0.0","dependencies":{` + names.String() + `}},` +
		`"node_modules/lib":{"resolved":"packages/lib","link":true},` +
		`"packages/lib":{"name":"lib","version":"1.0.0"}}}`
	result := parseNPM([]byte(data))
	if !result.Truncated {
		t.Errorf("got %+v, want truncated", result.Truncated)
	}
	for _, entry := range result.Entries {
		if entry.Name == "lib" {
			t.Errorf("%s listed, want the workspace link left out", brief(entry))
		}
	}
}

// TestPnpmBlockResolutionWithNoFieldsIsUnmodeled: js-yaml reads a `resolution:` with no value on
// its line and no field under it as null, which pnpm's pkgSnapshotToResolution throws for, as it
// does for `resolution: null`, so the file is js_lockfile_form_unmodeled at the key, whatever ends
// the entry.
func TestPnpmBlockResolutionWithNoFieldsIsUnmodeled(t *testing.T) {
	head := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  foo@1.0.0:\n    resolution:\n"
	for name, rest := range map[string]string{
		"another field":    "    hasBin: true\nsnapshots:\n  foo@1.0.0: {}\n",
		"another package":  "  bar@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		"another section":  "snapshots:\n  foo@1.0.0: {}\n",
		"the file's end":   "",
		"a comment before": "    # note\n    hasBin: true\n",
	} {
		if result := parsePnpm([]byte(head + rest)); !unmodeled(result) || result.ErrorLine != 10 ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line 10", name, result)
		}
	}
	result := parsePnpm([]byte(head + "      integrity: " + integrityA + "\n    hasBin: true\n"))
	clean(t, result)
	if len(result.Entries) != 1 {
		t.Errorf("entries = %q, want one", briefs(result))
	}
}

// TestPnpmValueOutsideTheWriterFormIsUnmodeled: pnpm 9.15.9 and 10.33.0 write the importers, the
// dependency maps and each 6.0 or 9.0 importer dependency as block mappings at fixed columns, a
// 5.x importer dependency as `name: version`, and each dependency's `version` and each member of
// a package's or a snapshot's dependency map as a plain or quoted string (convertToLockfileFile
// and sortLockfileKeys in lockfile/fs). Every other form at a key pnpm dereferences is
// js_lockfile_form_unmodeled at its line: a null or empty value, a flow collection, a sequence, a
// non-string scalar, a member off its column or a line below one, a scalar dependency in 6.0 or
// 9.0, a mapping one in 5.x, and a dependency with no `version`. The keys pnpm reads null at as
// empty are read, as are the writer's forms.
func TestPnpmValueOutsideTheWriterFormIsUnmodeled(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	importers := "lockfileVersion: '9.0'\nimporters:\n"
	dependency := "    dependencies:\n      foo:\n        specifier: 1.0.0\n        version: 1.0.0\n"
	packages := "packages:\n  foo@1.0.0:\n" + resolution
	snapshots := "snapshots:\n  foo@1.0.0: {}\n"
	full := importers + "  .:\n" + dependency + packages
	snapshotDeps := full + "snapshots:\n  foo@1.0.0:\n    dependencies:\n"
	legacy := "lockfileVersion: '6.0'\n"
	legacyDeps := legacy + "packages:\n  /foo@1.0.0:\n" + resolution + "    dependencies:\n"
	version5 := "lockfileVersion: 5.4\n"
	versionLine := importers + "  .:\n    dependencies:\n      foo:\n        specifier: 1.0.0\n        version: "
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      cfg:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n" + resolution +
		"snapshots:\n  cfg@1.0.0:\n    dependencies:\n"
	main := "---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\n"
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"null importer":                    {importers + "  .: null\n" + packages + snapshots, 3},
		"tilde importer":                   {importers + "  .: ~\n" + packages + snapshots, 3},
		"empty importer before a section":  {importers + "  .:\n" + packages + snapshots, 3},
		"empty importer before another":    {importers + "  .:\n  sub:\n" + dependency + packages, 3},
		"empty importer at the end":        {importers + "  .:\n", 3},
		"empty importer before a document": {importers + "  .:\n...\n", 3},
		"null dependency": {importers + "  .:\n    dependencies:\n      foo: null\n" + packages +
			snapshots, 5},
		"empty dependency before another": {importers + "  .:\n    dependencies:\n      foo:\n" +
			"      bar:\n        specifier: 1.0.0\n        version: 1.0.0\n" + packages, 5},
		"empty dependency before a group": {importers + "  .:\n    dependencies:\n      foo:\n" +
			"    devDependencies:\n      bar:\n        specifier: 1.0.0\n        version: 1.0.0\n" + packages, 5},
		"empty dependency at the end": {importers + "  .:\n    dependencies:\n      foo:\n", 5},
		"scalar dependency": {importers + "  .:\n    dependencies:\n      foo: 1.0.0\n" + packages +
			snapshots, 5},
		"scalar dependency before the version": {"importers:\n  .:\n    dependencies:\n      foo: 1.0.0\n" +
			"lockfileVersion: '9.0'\n" + packages + snapshots, 1},
		"dependency with no version": {importers + "  .:\n    dependencies:\n      foo:\n" +
			"        specifier: 1.0.0\n" + packages + snapshots, 5},
		"dependency sequence item": {importers + "  .:\n" + dependency + "      - bar\n" + packages, 8},
		"line below a dependency field": {importers + "  .:\n" + dependency + "          x: 1\n" + packages,
			8},
		"null version":      {versionLine + "null\n" + packages, 7},
		"integer version":   {versionLine + "123\n" + packages, 7},
		"float version":     {versionLine + "1.0\n" + packages, 7},
		"boolean version":   {versionLine + "true\n" + packages, 7},
		"timestamp version": {versionLine + "2020-01-01\n" + packages, 7},
		"integer specifier": {importers + "  .:\n    dependencies:\n      foo:\n        specifier: 1\n" +
			"        version: 1.0.0\n" + packages, 6},
		"flow specifier": {importers + "  .:\n    dependencies:\n      foo:\n        specifier: {}\n" +
			"        version: 1.0.0\n" + packages, 6},
		"version 6 importer dependency": {legacy + "importers:\n  .:\n    dependencies:\n      foo: ~\n" +
			"packages:\n  /foo@1.0.0:\n" + resolution, 5},
		"version 6 scalar importer dependency": {legacy + "importers:\n  .:\n    dependencies:\n" +
			"      foo: 1.0.0\npackages:\n  /foo@1.0.0:\n" + resolution, 5},
		"version 6 top-level null": {legacy + "dependencies:\n  foo: null\npackages:\n  /foo@1.0.0:\n" +
			resolution, 3},
		"version 6 top-level empty": {legacy + "dependencies:\n  foo:\npackages:\n  /foo@1.0.0:\n" +
			resolution, 3},
		"version 6 top-level scalar": {legacy + "dependencies:\n  foo: 1.0.0\npackages:\n  /foo@1.0.0:\n" +
			resolution, 3},
		"version 5 mapping dependency": {version5 + "dependencies:\n  foo:\n    specifier: 1.0.0\n" +
			"    version: 1.0.0\npackages:\n  /foo/1.0.0:\n" + resolution, 3},
		"version 5 float dependency": {version5 + "dependencies:\n  foo: 1.0\npackages:\n  /foo/1.0.0:\n" +
			resolution, 3},
		"empty entry before another":   {full + "  bar@1.0.0:\n  baz@1.0.0:\n" + resolution, 11},
		"empty entry before a section": {full + "  bar@1.0.0:\n" + snapshots, 11},
		"empty entry at the end":       {full + "  bar@1.0.0:\n", 11},
		"empty explicit entry":         {full + "  ? bar@1.0.0\n  :\n  baz@1.0.0:\n" + resolution, 11},
		"empty resolution":             {full + "  bar@1.0.0:\n    resolution:\n" + snapshots, 12},
		"null resolution":              {full + "  bar@1.0.0:\n    resolution: null\n" + snapshots, 12},
		"null package dependency":      {legacyDeps + "      bar: null\n", 6},
		"empty package dependency": {legacy + "packages:\n  /foo@1.0.0:\n" + resolution +
			"    optionalDependencies:\n      bar:\n  /bar@1.0.0:\n" + resolution, 6},
		"flow package dependencies": {legacy + "packages:\n  /foo@1.0.0:\n" + resolution +
			"    dependencies: {bar: 1.0.0}\n", 5},
		"integer package dependency":     {legacyDeps + "      bar: 123\n", 6},
		"off-column package dependency":  {legacyDeps + "     bar: 1.0.0\n", 6},
		"package dependency sequence":    {legacyDeps + "      - 1.0.0\n", 6},
		"null snapshot dependency":       {snapshotDeps + "      bar: null\n", 14},
		"empty snapshot dependency":      {full + "snapshots:\n  foo@1.0.0:\n    optionalDependencies:\n      bar:\n", 14},
		"flow mapping snapshot deps":     {full + "snapshots:\n  foo@1.0.0:\n    dependencies: {bar: null}\n", 13},
		"flow sequence snapshot deps":    {full + "snapshots:\n  foo@1.0.0:\n    dependencies: [null]\n", 13},
		"quoted empty snapshot deps":     {full + "snapshots:\n  foo@1.0.0:\n    dependencies: ''\n", 13},
		"off-column snapshot dependency": {snapshotDeps + "     bar: 1.0.0\n", 14},
		"deep snapshot dependency":       {snapshotDeps + "        bar: 1.0.0\n", 14},
		"snapshot dependency sequence":   {snapshotDeps + "      - null\n", 14},
		"integer snapshot dependency":    {snapshotDeps + "      bar: 123\n", 14},
		"boolean snapshot dependency":    {snapshotDeps + "      bar: true\n", 14},
		"float snapshot dependency":      {snapshotDeps + "      bar: 1.0\n", 14},
		"empty flow snapshot dependency": {snapshotDeps + "      bar: []\n", 14},
		"mapping snapshot dependency":    {snapshotDeps + "      bar: {}\n", 14},
		"nested snapshot dependency":     {snapshotDeps + "      bar:\n        x: 1.0.0\n", 14},
		"later off-column dependency": {snapshotDeps + "      bar: 1.0.0\n       baz: 1.0.0\n",
			15},
		"integer setup snapshot dependency": {setup + "      bar: 123\n" + main, 15},
		"null snapshots":                    {full + "snapshots: ~\n", 11},
		"empty snapshots":                   {full + "snapshots:\n", 11},
	} {
		if result := parsePnpm([]byte(test.data)); !unmodeled(result) || result.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
		}
	}
	for name, data := range map[string]string{
		"null importers":              "lockfileVersion: '9.0'\nimporters: ~\n" + packages + snapshots,
		"empty importers":             "lockfileVersion: '9.0'\nimporters:\n" + packages + snapshots,
		"null dependency map":         importers + "  .:\n    dependencies: ~\n" + packages + snapshots,
		"null packages":               importers + "  .: {}\npackages: ~\n",
		"null snapshot dependencies":  full + "snapshots:\n  foo@1.0.0:\n    dependencies: ~\n",
		"empty snapshot dependencies": full + "snapshots:\n  foo@1.0.0:\n    dependencies: {}\n",
		"null specifier": importers + "  .:\n    dependencies:\n      foo:\n        specifier: ~\n" +
			"        version: 1.0.0\n" + packages + snapshots,
		"quoted version":             versionLine + "'1.0'\n" + packages + snapshots,
		"string snapshot dependency": snapshotDeps + "      bar: 1.0.0\n      baz: '1.0'\n",
		"version 6 dependency":       legacyDeps + "      bar: 1.0.0\n",
		"version 5 scalar dependency": version5 + "dependencies:\n  foo: 1.0.0\npackages:\n  /foo/1.0.0:\n" +
			resolution,
	} {
		if result := parsePnpm([]byte(data)); result.Malformed || result.FormUnmodeled || result.Undecided {
			t.Errorf("%s: %+v, want read", name, result)
		}
	}
}

// TestBerryMetadataVersionOnlyInTheWriterFormIsRead: Yarn Berry writes `__metadata` `version`
// once, plain, at the section's column, and parseSyml keeps the last of a repeated key whatever
// its spelling, so a quoted or escaped `version`, or a second one, is js_lockfile_form_unmodeled
// at that line. A plain one with a space before its colon, which js-yaml reads as the same key,
// and a repeated `cacheKey`, which names no package, are read.
func TestBerryMetadataVersionOnlyInTheWriterFormIsRead(t *testing.T) {
	entry := "\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	for metadata, line := range map[string]int{
		"__metadata:\n  version: 8\n  \"vers\\u0069on\": 6\n": 3,
		"__metadata:\n  version: 8\n  version: 8\n":           3,
		"__metadata:\n  cacheKey: 10\n  'version': 8\n":       3,
		"__metadata:\n  \"version\": 8\n":                     2,
	} {
		result := parseYarn([]byte(metadata + entry))
		if !result.FormUnmodeled || result.ErrorLine != line || result.Malformed ||
			result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%q: %+v, want unmodeled at line %d", metadata, result, line)
		}
	}
	result := parseYarn([]byte("__metadata:\n  version : 8\n  cacheKey: 10\n  cacheKey: 9\n" + entry))
	clean(t, result)
	if len(result.Entries) != 1 {
		t.Errorf("entries = %q, want one", briefs(result))
	}
}

// TestNPMRepeatedKeyAfterTheNameCapIsNotModeled: npm writes each key once, so a project entry
// repeated after another entry outside node_modules, and a `dependencies` map repeated after a
// `devDependencies` map, are not modeled, after declarations that spend the name budget too.
func TestNPMRepeatedKeyAfterTheNameCapIsNotModeled(t *testing.T) {
	var names strings.Builder
	for index := range maxRecordsPerFile {
		if index > 0 {
			names.WriteByte(',')
		}
		fmt.Fprintf(&names, `"n%d":"1"`, index)
	}
	for name, data := range map[string]string{
		"a project entry": `{"lockfileVersion":3,"packages":{"":{},` +
			`"../other":{"version":"1.0.0","dependencies":{` + names.String() + `}},` +
			`"":{"name":"app","workspaces":["packages/lib"]},` +
			`"node_modules/lib":{"resolved":"packages/lib","link":true},` +
			`"packages/lib":{"name":"lib","version":"1.0.0"}}}`,
		"a dependency map": `{"lockfileVersion":3,"packages":{"":{"name":"app","dependencies":{},` +
			`"devDependencies":{` + names.String() + `},"dependencies":{"a":"^1.0.0"}},` +
			`"node_modules/a":{"version":"1.0.0"}}}`,
	} {
		if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", name, result)
		}
	}
}

// TestBerryRangeWithNoProtocolIsNotRead: Yarn Berry writes every header descriptor, resolution and
// install-state locator with a protocol, and parseRange gives a range with none a null protocol,
// which parseSpec refuses as a patch (patchUtils.ts at @yarnpkg/cli/4.9.2), so a yarn.lock header
// part or resolution with none is js_lockfile_form_unmodeled at its line with nothing listed, and
// an install-state locator with none is dropped and counted.
func TestBerryRangeWithNoProtocolIsNotRead(t *testing.T) {
	for name, test := range map[string]struct {
		header, resolution string
		line               int
	}{
		"a patch path":           {"pkg@#./a.patch", "pkg@#./a.patch", 4},
		"an encoded parent":      {"pkg@a@npm%3A1.0.0#./a.patch", "pkg@a@npm%3A1.0.0#./a.patch", 4},
		"an empty protocol":      {"pkg@:1.0.0", "pkg@npm:1.0.0", 4},
		"a bare range":           {"pkg@^1.0.0", "pkg@npm:1.0.0", 4},
		"a resolution with none": {"pkg@npm:^1.0.0", "pkg@1.0.0", 6},
	} {
		data := "__metadata:\n  version: 8\n\n\"" + test.header + "\":\n  version: 1.0.0\n  resolution: \"" +
			test.resolution + "\"\n"
		result := parseYarn([]byte(data))
		if !result.FormUnmodeled || result.ErrorLine != test.line || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
		}
	}
	data := "__metadata:\n  version: 8\n\n\"pkg@npm:^1.0.0, other@git@github.com:o/r.git#commit=abc\":\n" +
		"  version: 1.0.0\n  resolution: \"pkg@npm:1.0.0\"\n"
	if result := parseYarn([]byte(data)); result.FormUnmodeled || len(result.Entries) != 1 {
		t.Errorf("protocols with an @: %+v, want one listed", result)
	}
	state := "__metadata:\n  version: 1\n\n\"pkg@#./a.patch\":\n  locations:\n    - \"node_modules/pkg\"\n"
	if result := parseYarnState([]byte(state)); len(result.Entries) != 0 || result.Dropped != 1 {
		t.Errorf(".yarn-state.yml: %+v, want none listed and 1 dropped", result)
	}
}

// TestBerryHeaderRangesByLockfileVersion: Yarn 2 and 3 store some header descriptors unbound,
// with a bare semver range, as in yarnpkg/berry's own yarn.lock at @yarnpkg/cli/2.4.3 (version 4)
// and jupyterlab/lumino's (version 6), and every major stores a GitHub shorthand as written
// (GitResolver.bindDescriptor), so those header parts are read, and a declared range matches
// them as it matches an `npm:` header. Yarn 4 normalizes every descriptor it stores, so a bare
// range in a version 7 or later header is js_lockfile_form_unmodeled at its line.
func TestBerryHeaderRangesByLockfileVersion(t *testing.T) {
	root := func(dependencies string) string {
		return "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
			"  dependencies:\n" + dependencies + "  languageName: unknown\n  linkType: soft\n\n"
	}
	yarn2 := root("    gatsby-remark-table-of-contents: arcanis/gatsby-remark-table-of-contents#patch-1\n"+
		"    resolve: ^1.10.0\n") +
		"\"gatsby-remark-table-of-contents@arcanis/gatsby-remark-table-of-contents#patch-1\":\n" +
		"  version: 0.0.9\n" +
		"  resolution: \"gatsby-remark-table-of-contents@https://github.com/arcanis/gatsby-remark-table-of-contents.git#commit=d2c703bb06801ae992513f14599cde84d03a4aac\"\n" +
		"  dependencies:\n    js-yaml: ^3.13.1\n  checksum: 5972\n  languageName: node\n  linkType: hard\n\n" +
		"\"resolve@^1.1.6, resolve@^1.10.0, resolve@^1.12.0\":\n  version: 1.14.1\n" +
		"  resolution: \"resolve@npm:1.14.1\"\n  dependencies:\n    path-parse: ^1.0.6\n" +
		"  checksum: 7bc9\n  languageName: node\n  linkType: hard\n"
	lumino := root("    \"@lumino/algorithm\": ^2.0.5\n    lodash: ^4.17.21\n") +
		"\"@lumino/algorithm@^2.0.5, @lumino/algorithm@workspace:packages/algorithm\":\n" +
		"  version: 0.0.0-use.local\n  resolution: \"@lumino/algorithm@workspace:packages/algorithm\"\n" +
		"  dependencies:\n    lodash: ^4.17.21\n  languageName: unknown\n  linkType: soft\n\n" +
		"\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n" +
		"  checksum: abc\n  languageName: node\n  linkType: hard\n"
	for name, test := range map[string]struct {
		data string
		want []string
		line int
	}{
		"Yarn 2, version 4": {data: "__metadata:\n  version: 4\n  cacheKey: 7\n\n" + yarn2, want: []string{
			"gatsby-remark-table-of-contents@0.0.9 direct_root", "resolve@1.14.1 direct_root"}},
		"Yarn 3, version 6": {data: "__metadata:\n  version: 6\n  cacheKey: 8\n\n" + lumino,
			want: []string{"lodash@4.17.21 direct_root"}},
		"a shorthand, version 8": {data: "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n" + yarn2[:strings.Index(yarn2, "\"resolve@")],
			want: []string{"gatsby-remark-table-of-contents@0.0.9 direct_root"}},
		"a bare range, version 8": {data: "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n" + lumino, line: 14},
		"a tag with an underscore, version 6": {data: "__metadata:\n  version: 6\n  cacheKey: 8\n\n" + root("    foo: next_1\n") +
			"\"foo@next_1\":\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n  languageName: node\n  linkType: hard\n",
			want: []string{"foo@1.0.0 direct_root"}},
	} {
		result := parseYarn([]byte(test.data))
		if test.line > 0 {
			if !result.FormUnmodeled || result.ErrorLine != test.line || len(result.Entries) != 0 {
				t.Errorf("%s: %+v, want unmodeled at line %d", name, result, test.line)
			}
			continue
		}
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Name+"@"+entry.Version+" "+entry.Relationship)
		}
		slices.Sort(got)
		if result.FormUnmodeled || result.Malformed || result.Dropped != 0 || !slices.Equal(got, test.want) {
			t.Errorf("%s: %q (%+v), want %q", name, got, result, test.want)
		}
	}
}

// TestPnpmUnsupportedVersionAfterAHeldVerdict: a form pnpm-lock.yaml's scan holds to the file's
// end, such as a quoted `patched` value, is judged by the layout of a version the table reads, so
// a lockfileVersion it does not read reports js_lockfile_version_unsupported whether it comes
// before or after that form.
func TestPnpmUnsupportedVersionAfterAHeldVerdict(t *testing.T) {
	entry := "packages:\n  /a@1.0.0:\n    resolution: {integrity: sha512-x}\n    patched: 'false'\n"
	for name, data := range map[string]string{
		"version first": "lockfileVersion: '13.0'\n" + entry,
		"version after": entry + "lockfileVersion: '13.0'\n",
	} {
		if result := parsePnpm([]byte(data)); !result.Unsupported || result.FormUnmodeled {
			t.Errorf("%s: %+v, want unsupported", name, result)
		}
	}
}

// TestPnpmTopLevelKeyOrder: pnpm writes each document's top-level keys in sortLockfileKeys' order,
// lockfileVersion first, then the other ROOT_KEYS, then importers or the top-level dependency maps,
// then packages, then the keys outside ROOT_KEYS in lexical order, snapshots among them, and the
// setup document in the same order (writeEnvLockfile), while pnpm reads each document as a
// whole. A file in that order is read, and each other order of the keys the scan
// depends on is unmodeled at the first key out of order, or unsupported when the version is one
// this table does not read.
func TestPnpmTopLevelKeyOrder(t *testing.T) {
	version := "lockfileVersion: '9.0'\n"
	importers := "importers:\n  .:\n    dependencies:\n      my-tool:\n        specifier: npm:1.2.3_tools@2.0.0\n" +
		"        version: 1.2.3_tools@2.0.0\n"
	packages := "packages:\n  1.2.3_tools@2.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"  my-tool@1.2.3:\n    resolution: {integrity: " + integrityB + "}\n"
	snapshots := "snapshots:\n  1.2.3_tools@2.0.0: {}\n  my-tool@1.2.3: {}\n"
	setupImporters := "importers:\n  .:\n    configDependencies:\n      my-hook:\n        specifier: 1.0.0\n" +
		"        version: 1.0.0\n"
	setupPackages := "packages:\n  my-hook@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"  helper@2.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	setupSnapshots := "snapshots:\n  my-hook@1.0.0:\n    dependencies:\n      helper: 2.0.0\n  helper@2.0.0: {}\n"
	lockfile := "---\n" + version + "importers:\n  .: {}\n"
	// The other ROOT_KEYS come before importers, and the keys outside ROOT_KEYS after packages in
	// lexical order, none of which names a row.
	settings := "settings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n"
	trailing := "ignoredOptionalDependencies:\n  - fsevents\n"
	timeKey := "time:\n  my-tool@1.2.3: '2024-01-01T00:00:00.000Z'\n"
	result := parsePnpm([]byte(version + settings + importers + packages + trailing + snapshots + timeKey))
	clean(t, result)
	// Each control compares every row, so a row left out or listed twice fails it too.
	var got []string
	for _, entry := range result.Entries {
		got = append(got, entry.Name+" "+entry.Relationship)
	}
	slices.Sort(got)
	if want := []string{"1.2.3_tools " + relationshipDirectRoot, "my-tool " + relationshipIndirect}; !slices.Equal(got, want) {
		t.Errorf("writer order: %q, want %q", got, want)
	}
	result = parsePnpm([]byte("---\n" + version + setupImporters + setupPackages + setupSnapshots + lockfile))
	clean(t, result)
	got = nil
	for _, entry := range result.Entries {
		got = append(got, entry.Name+" "+entry.DependencyType)
	}
	slices.Sort(got)
	if want := []string{"helper " + dependencyTypeConfig, "my-hook " + dependencyTypeConfig}; !slices.Equal(got, want) {
		t.Errorf("setup writer order: %q, want %q", got, want)
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"lockfileVersion after importers":       {importers + packages + snapshots + version, 1},
		"lockfileVersion after setup snapshots": {"---\n" + setupImporters + setupPackages + setupSnapshots + version + lockfile, 2},
		"setup snapshots before importers":      {"---\n" + version + setupSnapshots + setupImporters + setupPackages + lockfile, 8},
		"packages before importers":             {version + packages + importers + snapshots, 7},
		"snapshots before packages":             {version + importers + snapshots + packages, 11},
		"5.x dependency map after packages": {"lockfileVersion: 5.4\npackages:\n  /a/1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\ndependencies:\n  a: 1.0.0\n", 5},
	} {
		if got := parsePnpm([]byte(test.data)); !unmodeled(got) || got.ErrorLine != test.line {
			t.Errorf("%s: %+v, want unmodeled at line %d", name, got, test.line)
		}
	}
	if got := parsePnpm([]byte(importers + packages + "lockfileVersion: '13.0'\n")); !got.Unsupported || len(got.Entries) != 0 {
		t.Errorf("unsupported version after importers: %+v, want unsupported", got)
	}
	if got := parsePnpm([]byte(importers + packages)); !got.Malformed || len(got.Entries) != 0 {
		t.Errorf("no version after importers: %+v, want malformed", got)
	}
}

// TestBerryUnsupportedVersionOverAHeldVerdict: a verdict a Berry yarn.lock's scan holds with an
// entry's mapping, such as an entry with no resolution, is judged by the layout of a version the
// table reads, so a `__metadata` version it does not read reports js_lockfile_version_unsupported
// whether it comes before or after that entry.
func TestBerryUnsupportedVersionOverAHeldVerdict(t *testing.T) {
	metadata := "__metadata:\n  version: 11\n  cacheKey: 11\n\n"
	entry := "\"foo@npm:1.0.0\":\n  version: 1.0.0\n  linkType: hard\n\n"
	for name, data := range map[string]string{
		"version first": metadata + entry,
		"version after": entry + metadata,
	} {
		if result := parseYarn([]byte(data)); !result.Unsupported || result.FormUnmodeled || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported", name, result)
		}
	}
	if result := parseYarn([]byte(strings.Replace(metadata, "11\n", "8\n", 1) + entry)); !result.FormUnmodeled || result.ErrorLine != 5 {
		t.Errorf("a version this table reads: %+v, want unmodeled at line 5", result)
	}
}

// TestBerryExplicitHeaderVerdictIsAHeadersVerdict: an explicit `? header` with its `:` line is
// read in full, so a header outside the forms the scan reads is held with its mapping as the same
// header on its own line is: js_lockfile_form_unmodeled at the `?` line in a version the table
// reads, and js_lockfile_version_unsupported in one it does not, never js_lockfile_tab_ambiguous.
func TestBerryExplicitHeaderVerdictIsAHeadersVerdict(t *testing.T) {
	fields := ":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  linkType: hard\n"
	read := parseYarn([]byte("__metadata:\n  version: 8\n\n? \"badheader\"\n" + fields))
	if !read.FormUnmodeled || read.Undecided || read.ErrorLine != 4 || len(read.Entries) != 0 {
		t.Errorf("version 8: %+v, want unmodeled at line 4", read)
	}
	unread := parseYarn([]byte("__metadata:\n  version: 11\n\n? \"badheader\"\n" + fields))
	if !unread.Unsupported || unread.Undecided || unread.FormUnmodeled || len(unread.Entries) != 0 {
		t.Errorf("version 11: %+v, want unsupported", unread)
	}
	control := parseYarn([]byte("__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n" + fields))
	if control.FormUnmodeled || control.Undecided || control.Malformed || len(control.Entries) != 1 {
		t.Errorf("control: %+v, want one row, complete", control)
	}
	if noColon := parseYarn([]byte("__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\"\n")); !noColon.Undecided || noColon.ErrorLine != 4 {
		t.Errorf("no `:` line: %+v, want tab-ambiguous at line 4", noColon)
	}
}

// TestPnpmUnsupportedVersionAfterANullSnapshot: a null snapshot is judged by the layout of a
// version the table reads, so a lockfileVersion it does not read, after it, reports
// js_lockfile_version_unsupported, and in a version it reads the snapshot stays unmodeled at its
// line.
func TestPnpmUnsupportedVersionAfterANullSnapshot(t *testing.T) {
	for name, test := range map[string]struct {
		snapshots string
		line      int
	}{
		"no value then the next section": {"snapshots:\n  foo@1.0.0:\n", 3},
		"tilde":                          {"snapshots:\n  foo@1.0.0: ~\n", 3},
		"no value then another snapshot": {"snapshots:\n  foo@1.0.0:\n  bar@1.0.0: {}\n", 3},
	} {
		if result := parsePnpm([]byte(test.snapshots + "lockfileVersion: '13.0'\n")); !result.Unsupported || result.FormUnmodeled {
			t.Errorf("%s, version after: %+v, want unsupported", name, result)
		}
		if result := parsePnpm([]byte("lockfileVersion: '9.0'\n" + test.snapshots)); !result.FormUnmodeled || result.ErrorLine != test.line {
			t.Errorf("%s, version 9.0: %+v, want unmodeled at line %d", name, result, test.line)
		}
	}
}

// TestUnpairedSurrogateEscapesAreNotRead: Go's decoder reads an unpaired UTF-16 surrogate escape
// as U+FFFD, where JSON.parse keeps it as one code unit, so `"\ud800"` and `"\ufffd"` are two
// names to npm. jsonKey refuses such a key and accepts a pair, an escaped backslash and U+FFFD
// itself. An npm key outside node_modules with one makes the file not modeled, rather than
// listing the 1.0.0 entry npm does not resolve the link to, a `resolved` with one drops its link
// rather than naming the U+FFFD entry, a key under node_modules with one is dropped rather than
// replacing the U+FFFD copy, a version 1 name with one is dropped with its children, and one at
// the top level or among an entry's members is passed over, in package.json and a .corepack too.
// A bun.lock with one anywhere, and pnpm's JSON record of skipped packages with one in a key or a
// path, are not modeled.
func TestUnpairedSurrogateEscapesAreNotRead(t *testing.T) {
	for _, raw := range []string{`"\ud800"`, `"\udc00"`, `"a\uDBFF"`, `"\ud800\u0041"`, `"\ud800\ud800\udc00"`,
		`"\ud800x"`, `"\udfff\ud800"`, `"\u00e9\ud800\n"`} {
		if key, ok := jsonKey([]byte(raw)); ok {
			t.Errorf("jsonKey(%s) = %q, true, want refused", raw, key)
		}
	}
	for raw, want := range map[string]string{`"\ud83d\ude00"`: "\U0001F600", `"\uD83D\uDE00"`: "\U0001F600",
		`"\ufffd"`: "\ufffd", `"\\ud800"`: `\ud800`, `"\u00e9\ud800\udc00"`: "\u00e9\U00010000"} {
		if got, ok := jsonKey([]byte(raw)); !ok || got != want {
			t.Errorf("jsonKey(%s) = %q, %v, want %q", raw, got, ok, want)
		}
	}
	link := `"": {"dependencies": {"local": "file:../x"}}, "node_modules/local": {"link": true, "resolved": `
	probe := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + link + `"../` + "\ufffd" + `"}, ` +
		`"../` + "\ufffd" + `": {"name": "local", "version": "2.0.0"}, "../\ud800": {"name": "local", "version": "1.0.0"}}}`))
	if !probe.FormUnmodeled || probe.Malformed || len(probe.Entries) != 0 {
		t.Errorf("a target key with a lone surrogate: %+v, want not modeled, nothing listed", probe)
	}
	resolved := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + link + `"../\ud800"}, ` +
		`"../` + "\ufffd" + `": {"name": "local", "version": "2.0.0"}}}`))
	if resolved.FormUnmodeled || resolved.Malformed || resolved.Dropped != 1 || len(resolved.Entries) != 0 {
		t.Errorf("a resolved with a lone surrogate: %+v, want the link dropped, nothing listed", resolved)
	}
	nested := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"node_modules/` + "\ufffd" + `/node_modules/b": ` +
		`{"version": "2.0.0"}, "node_modules/\ud800/node_modules/b": {"version": "1.0.0"}}}`))
	if nested.FormUnmodeled || nested.Dropped != 1 || len(nested.Entries) != 1 || nested.Entries[0].Version != "2.0.0" {
		t.Errorf("a node_modules key with a lone surrogate: %+v, want it dropped and b@2.0.0 listed", nested)
	}
	passed := parseNPM([]byte(`{"\ud800": 1, "lockfileVersion": 3, "packages": {"node_modules/a": ` +
		`{"\ud800": "9.9.9", "version": "1.0.0"}}}`))
	if passed.Malformed || passed.Dropped != 0 || len(passed.Entries) != 1 || passed.Entries[0].Version != "1.0.0" {
		t.Errorf("keys with a lone surrogate npm does not read: %+v, want a@1.0.0 listed", passed)
	}
	legacy := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": {"\ud800": {"version": "1.0.0", ` +
		`"dependencies": {"b": {"version": "2.0.0"}}}, "` + "\ufffd" + `": {"version": "1.0.0"}, "c": {"version": "1.0.0"}}}`))
	if legacy.Malformed || legacy.Dropped != 2 || len(legacy.Entries) != 1 || legacy.Entries[0].Name != "c" {
		t.Errorf("a version 1 name with a lone surrogate: %+v, want it and U+FFFD dropped, c listed", legacy)
	}
	bun := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "^1.0.0"}}}, ` +
		`"packages": {"a": ["a@1.0.0", "", {}, ""], "\ud800": ["a@1.0.0", "", {}, ""]}}`))
	if !bun.FormUnmodeled || len(bun.Entries) != 0 {
		t.Errorf("a bun.lock with a lone surrogate: %+v, want not modeled", bun)
	}
	// Bun's reader decodes a top-level key with one and passes over it, so the file is not
	// refused: it is not modeled, or unsupported at a version Bun does not read.
	if bun := parseBun([]byte("{\"lockfileVersion\": 1,\n\"\\ud800\": 1, \"workspaces\": {\"\": {}}, \"packages\": {}}")); !unmodeled(bun) ||
		bun.ErrorLine != 2 {
		t.Errorf("a bun.lock top-level key with a lone surrogate: %+v, want not modeled at line 2", bun)
	}
	if bun := parseBun([]byte(`{"lockfileVersion": 4, "\ud800": 1, "workspaces": {"": {}}, "packages": {}}`)); !bun.Unsupported ||
		bun.Malformed {
		t.Errorf("a bun.lock top-level key with a lone surrogate at version 4: %+v, want unsupported", bun)
	}
	if manifest := parseManifest([]byte(`{"\ud800": 1, "packageManager": "pnpm@9.0.0"}`)); manifest.Malformed ||
		len(manifest.Entries) != 1 {
		t.Errorf("a package.json key with a lone surrogate: %+v, want pnpm listed", manifest)
	}
	savedRead := readCorepackMarker
	t.Cleanup(func() { readCorepackMarker = savedRead })
	readCorepackMarker = func(string, string, string, fsscan.ReadOpts) ([]byte, error) {
		return []byte(`{"\ud800": 1, "hash": "sha512.00"}`), nil
	}
	if found, finding, finished := corepackVersion("home", "owner", "dir", "yarn", "4.5.0"); !finished ||
		finding != nil || !found.checksumOnly {
		t.Errorf("a .corepack key with a lone surrogate: %+v, %+v, %v, want read with its hash", found, finding, finished)
	}
	for name, data := range map[string]string{
		"key":  "{\"layoutVersion\": 5,\n\"\\ud800\": 1, \"skipped\": []}",
		"path": `{"layoutVersion": 5, "skipped": ["/a@1.0.0\ud800"]}`,
	} {
		if result := parsePnpmModules([]byte(data)); !result.FormUnmodeled || name == "key" && result.ErrorLine != 2 {
			t.Errorf(".modules.yaml %s with a lone surrogate: %+v, want not modeled", name, result)
		}
	}
}

// TestInvalidUTF8IsNotRead: Node reads a file as UTF-8 text, which turns E2 82 into one U+FFFD,
// where Go's decoder writes one for each byte, so npm reads "../<E2 82>" as the key "../�"
// and keeps the 1.0.0 entry the link resolves to, which the table would read as another key. A
// lockfile or install record with a byte sequence that is not UTF-8 is not modeled, at its line,
// and package.json is still read unless a value read from it has one.
func TestInvalidUTF8IsNotRead(t *testing.T) {
	data := "{\"lockfileVersion\": 3, \"packages\": {\n" +
		"\"\": {\"dependencies\": {\"local\": \"file:../�\"}},\n" +
		"\"node_modules/local\": {\"link\": true, \"resolved\": \"../�\"},\n" +
		"\"../�\": {\"name\": \"local\", \"version\": \"2.0.0\"},\n" +
		"\"../\xe2\x82\": {\"name\": \"local\", \"version\": \"1.0.0\"}}}"
	want := []projectscan.Warning{{Code: warnLockfileFormUnmodeled, Line: 5}}
	if parsed := parseFile(packageLockFile, []byte(data)); !parsed.Unusable ||
		!reflect.DeepEqual(parsed.Findings, want) || len(parsed.Value.Entries) != 0 {
		t.Errorf("npm keys that differ in bytes that are not UTF-8: %+v, want %+v", parsed, want)
	}
	for _, file := range sourceFiles {
		if file == manifestFile {
			continue
		}
		want := []projectscan.Warning{{Code: warnLockfileFormUnmodeled, Line: 2}}
		if parsed := parseFile(file, []byte("{\n\"\xed\xa0\x80\": 1}")); !parsed.Unusable ||
			!reflect.DeepEqual(parsed.Findings, want) {
			t.Errorf("%s with an encoded surrogate: %+v, want %+v", file, parsed.Findings, want)
		}
	}
	if result := parseManifest([]byte("{\"description\": \"caf\xe9\", \"packageManager\": \"pnpm@9.0.0\"}")); result.Dropped != 0 ||
		len(result.Entries) != 1 {
		t.Errorf("package.json with a Latin-1 description: %+v, want pnpm listed", result)
	}
	for _, data := range []string{
		"{\"packageManager\": \"pnpm@9.0.0\", \"devEngines\": {\"packageManager\": {\"name\": \"pnpm\", \"onFail\": \"warn\xe2\x82\"}}}",
		"{\"devEngines\": {\"packageManager\": {\"name\": \"pnpm\xff\", \"version\": \"9.0.0\"}}}",
	} {
		if result := parseManifest([]byte(data)); result.Dropped != 1 || len(result.Entries) != 0 {
			t.Errorf("package.json %q: %+v, want the pin dropped and counted", data, result)
		}
	}
}

// TestBunRepeatedPackageOrRootIsRefused: Bun's writer writes each `packages` key and the root
// workspace once, so a file that repeats either, where the table would list the last entry of the
// key or merge both roots' declarations, is not modeled.
func TestBunRepeatedPackageOrRootIsRefused(t *testing.T) {
	repeated := `{"lockfileVersion": 1, "workspaces": {"": {}}, ` +
		`"packages": {"a": ["a@1.0.0", "", {}, ""], "a": ["a@2.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(repeated)); !unmodeled(result) {
		t.Errorf("a repeated packages key: %q, %+v, want not modeled", briefs(result), result)
	}
	roots := `{"lockfileVersion": 1, "workspaces": {"": {}, "": {"dependencies": {"a": "1.0.0"}}}, ` +
		`"packages": {"a": ["a@1.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(roots)); !unmodeled(result) {
		t.Errorf("a repeated root workspace: %q, %+v, want not modeled", briefs(result), result)
	}
}

// TestBunInexactOrRepeatedMembersAreNotModeled: Bun's writer writes each workspace and package
// field once, with its exact name and type, so a workspace's repeated `name`, `unresolved` or
// dependency group, a `Name`, a package's `HASINSTALLSCRIPT` or repeated `hasInstallScript`, a
// member workspace with no string name, a root whose name is not a string and a member version that
// is not a string make the file not modeled. Bun keeps the last member of a name, so a repeated
// member name, in writer form, and a version Bun's parser decides are not modeled either.
func TestBunInexactOrRepeatedMembersAreNotModeled(t *testing.T) {
	lock := func(workspaces, packages string) string {
		return `{"lockfileVersion": 1, "workspaces": {` + workspaces + `}, "packages": {` + packages + `}}`
	}
	plainA := `"a": ["a@1.0.0", "", {}, ""]`
	member := `"ws-a": ["ws-a@workspace:apps/a"], "ws-a/dep": ["dep@1.0.0", "", {}, ""]`
	for name, data := range map[string]string{
		"a root Name":            lock(`"": {"name": "root", "Name": 123}`, plainA),
		"a member Name":          lock(`"": {}, "apps/a": {"name": "ws-a", "Name": "ws-b", "dependencies": {"dep": "1.0.0"}}`, member),
		"a repeated member name": lock(`"": {}, "apps/a": {"name": "ws-a", "name": "ws-b", "dependencies": {"dep": "1.0.0"}}`, member),
		"a repeated unresolved":  lock(`"": {"optionalDependencies": {"a": "1.0.0"}, "unresolved": ["a"], "unresolved": []}`, plainA),
		"a repeated group":       lock(`"": {"dependencies": {}, "dependencies": {"a": "1.0.0"}}`, plainA),
		"a repeated group typed": lock(`"": {"dependencies": {}, "dependencies": 123}`, plainA),
		"a HASINSTALLSCRIPT":     lock(`"": {}`, `"a": ["a@1.0.0", "", {"HASINSTALLSCRIPT": true}, ""]`),
		"a repeated hasInstallScript": lock(`"": {}`,
			`"a": ["a@1.0.0", "", {"hasInstallScript": true, "hasInstallScript": true}, ""]`),
		"a hasInstallScript of false": lock(`"": {}`, `"a": ["a@1.0.0", "", {"hasInstallScript": false}, ""]`),
		"a member with no name":       lock(`"": {}, "apps/a": {"dependencies": {"a": "1.0.0"}}`, plainA),
		"a null member name":          lock(`"": {}, "apps/a": {"name": null}`, plainA),
		"a null root name":            lock(`"": {"name": null}`, plainA),
		"a member version 5":          lock(`"": {}, "apps/a": {"name": "w", "version": 5}`, plainA),
	} {
		if result := parseBun([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %q, %+v, want not modeled at line 1", name, briefs(result), result)
		}
	}
	for name, workspaces := range map[string]string{
		"a member version Bun's parser decides": `"": {}, "apps/a": {"name": "w", "version": "1.0"}`,
		"two members of one name": `"": {}, "apps/a": {"name": "w", "dependencies": {"a": "1.0.0"}}, ` +
			`"apps/b": {"name": "w"}`,
	} {
		if result := parseBun([]byte(lock(workspaces, plainA))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
}

// TestBunVersion0MembersAreUnmodeled: Bun 1.4.5 reads a version 0 member's declarations from its
// `name@workspace:path` entry in `packages`, refuses that entry without them, skips the member's
// `workspaces` declarations and binds none of the entry's when it reads the file, so a version 0
// file with a member is not modeled, with the member in `workspaces` or only in `packages`, while
// one with only the root is read, and the same member at version 1 is.
func TestBunVersion0MembersAreUnmodeled(t *testing.T) {
	lock := func(version, member, entry string) string {
		return `{"lockfileVersion": ` + version + `, "workspaces": {"": {}` + member + `}, "packages": {` +
			entry + `"a": ["a@1.0.0", "", {}, ""]}}`
	}
	withMember := `, "apps/w": {"name": "w", "dependencies": {"a": "1.0.0"}}`
	for name, data := range map[string]string{
		"declared in packages": lock("0", `, "apps/w": {"name": "w"}`,
			`"w": ["w@workspace:apps/w", {"dependencies": {"a": "1.0.0"}}], `),
		"declared in workspaces": lock("0", withMember, `"w": ["w@workspace:apps/w", {}], `),
		"a null member group":    lock("0", `, "apps/w": {"name": "w", "dependencies": null}`, `"w": ["w@workspace:apps/w", {}], `),
		"a member range typed":   lock("0", `, "apps/w": {"name": "w", "dependencies": {"a": 1}}`, `"w": ["w@workspace:apps/w", {}], `),
		"an entry only":          lock("0", "", `"w": ["w@workspace:apps/w"], `),
	} {
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	rootOnly := parseBun([]byte(`{"lockfileVersion": 0, "workspaces": {"": {"dependencies": {"a": "1.0.0"}}}, ` +
		`"packages": {"a": ["a@1.0.0", "", {}, ""]}}`))
	clean(t, rootOnly)
	if got := briefs(rootOnly); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod remote - -"}) {
		t.Errorf("version 0, root only: %q", got)
	}
	version1 := parseBun([]byte(lock("1", withMember, `"w": ["w@workspace:apps/w"], `)))
	clean(t, version1)
	if got := briefs(version1); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_workspace/prod remote - -"}) {
		t.Errorf("version 1: %q", got)
	}
}

// TestBunWorkspaceLinkByTheEntryAtItsName: Bun's reader puts each member under its name before it
// reads `packages`, and only an entry there that is not a workspace replaces it, so a member with
// no entry at its name is linked and its declaration matches `<name>/<dependency>`. A workspace
// entry for another path, which Bun reads as linked, and a `file:` entry, which Bun refuses, are
// not modeled, and a root dependency's registry entry there leaves the member unlinked.
func TestBunWorkspaceLinkByTheEntryAtItsName(t *testing.T) {
	lock := func(entry string) string {
		return `{"lockfileVersion": 2, "workspaces": {"": {},
		  "packages/a": {"name": "a", "dependencies": {"foo": "^2.0.0"}}},
		  "packages": {` + entry + `"foo": ["foo@1.0.0", "", {}, ""], "a/foo": ["foo@2.0.0", "", {}, ""],
		  "./a/foo": ["foo@3.0.0", "", {}, ""]}}`
	}
	absent := parseBun([]byte(lock("")))
	clean(t, absent)
	want := []string{"foo@1.0.0 indirect/- remote - -", "foo@2.0.0 direct_workspace/prod remote - -",
		"foo@3.0.0 indirect/- remote - -"}
	if got := briefs(absent); !reflect.DeepEqual(got, want) {
		t.Errorf("no entry at the name: %q, want %q", got, want)
	}
	unlinked := parseBun([]byte(lock(`"a": ["a@9.0.0", "", {}, ""], `)))
	clean(t, unlinked)
	want = []string{"a@9.0.0 indirect/- remote - -", "foo@1.0.0 indirect/- remote - -",
		"foo@2.0.0 indirect/- remote - -", "foo@3.0.0 direct_workspace/prod remote - -"}
	if got := briefs(unlinked); !reflect.DeepEqual(got, want) {
		t.Errorf("a registry entry at the name: %q, want %q", got, want)
	}
	for name, entry := range map[string]string{
		"a workspace entry for another path": `"a": ["a@workspace:packages/b"], `,
		"a workspace entry for another name": `"a": ["b@workspace:packages/a"], `,
		"a file entry":                       `"a": ["a@file:../a", {}], `,
		"an identifier that is not a string": `"a": [1], `,
	} {
		if result := parseBun([]byte(lock(entry))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
}

// TestBunMemberDeclarationsOfAnotherTypeAreNotModeled: Bun's writer writes a member's dependency
// groups as objects of strings, so a member with a null group or a range of another type makes the
// file not modeled, whether or not another member has its name.
func TestBunMemberDeclarationsOfAnotherTypeAreNotModeled(t *testing.T) {
	lock := func(members string) string {
		return `{"lockfileVersion": 2, "workspaces": {"": {}` + members + `},
		  "packages": {"foo": ["foo@1.0.0", "", {}, ""]}}`
	}
	for name, members := range map[string]string{
		"a null group":                 `, "packages/a": {"name": "a", "dependencies": null}, "packages/b": {"name": "a", "dependencies": {"foo": "^1.0.0"}}`,
		"a typed range":                `, "packages/a": {"name": "a", "dependencies": {"foo": 1}}, "packages/b": {"name": "a"}`,
		"one member":                   `, "packages/b": {"name": "a", "dependencies": null}`,
		"a member before another name": `, "packages/b": {"name": "a", "dependencies": null}, "packages/c": {"name": "c"}`,
	} {
		if result := parseBun([]byte(lock(members))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
}

// TestLockfileVersionSpelledWithAFractionIsUnmodeled: Bun's reader takes a number with no fraction
// as the version and JSON.parse reads `3.0` as 3, while both writers write an integer, so a version
// written with a fraction or an exponent is not modeled, in bun.lock, package-lock.json and npm's
// hidden lockfile, and Bun refuses a version with a fraction that is not zero. Bun's writer writes
// version 0 as `0`, so `-0` is not modeled either.
func TestLockfileVersionSpelledWithAFractionIsUnmodeled(t *testing.T) {
	for _, version := range []string{"1.0", "2e0", "2E0", "3.0", "0.0", "-0.0", "10e-1"} {
		data := `{"lockfileVersion": ` + version + `, "workspaces": {"": {}}, "packages": {"a": ["a@1.0.0", "", {}, ""]}}`
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("bun.lock %s: %q, %+v, want not modeled", version, briefs(result), result)
		}
	}
	for _, version := range []string{"1.5", "-1.0", "1e10"} {
		data := `{"lockfileVersion": ` + version + `, "workspaces": {"": {}}, "packages": {}}`
		if result := parseBun([]byte(data)); !result.Malformed {
			t.Errorf("bun.lock %s: %+v, want malformed", version, result)
		}
	}
	for _, version := range []string{"3.0", "3e0", "2.0", "2.5", "1.0"} {
		data := `{"lockfileVersion": ` + version + `, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("package-lock.json %s: %q, %+v, want not modeled", version, briefs(result), result)
		}
		if result := parseNPMHidden([]byte(data)); !unmodeled(result) {
			t.Errorf("hidden lockfile %s: %q, %+v, want not modeled", version, briefs(result), result)
		}
	}
	if result := parseBun([]byte(`{"lockfileVersion": 2, "workspaces": {"": {}}, "packages": {}}`)); result.Malformed ||
		result.FormUnmodeled {
		t.Errorf("bun.lock 2: %+v, want read", result)
	}
	if result := parseBun([]byte(`{"lockfileVersion": -0, "workspaces": {"": {}}, "packages": {}}`)); !unmodeled(result) {
		t.Errorf("bun.lock -0: %+v, want not modeled", result)
	}
}

// TestNPMFalseMapsAreNotModeled: arborist reads a `packages`, `dependencies` or dependency map
// that JavaScript reads as false as an empty one, and npm writes each only as an object, at the
// versions "TestParseNPMTheVersionDecidesTheMaps" lists, so such a map, or a version 1 tree that
// is another value, which for...in walks, makes the file not modeled at its line.
func TestNPMFalseMapsAreNotModeled(t *testing.T) {
	dependencies := `"dependencies": {"good": {"version": "1.0.0"}}`
	for _, falsy := range []string{"null", "false", `""`, "0", "0.0", "-0"} {
		for name, data := range map[string]string{
			"version 1 packages":            `{"lockfileVersion": 1, "packages": ` + falsy + `, ` + dependencies + `}`,
			"version 3 packages":            `{"lockfileVersion": 3, "packages": ` + falsy + `, ` + dependencies + `}`,
			"version 1 dependencies":        `{"lockfileVersion": 1, "dependencies": ` + falsy + `}`,
			"a version 1 entry's tree":      `{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": ` + falsy + `}}}`,
			"the project's dependencies":    `{"lockfileVersion": 3, "packages": {"": {"dependencies": ` + falsy + `}}}`,
			"the project's devDependencies": `{"lockfileVersion": 3, "packages": {"": {"devDependencies": ` + falsy + `}}}`,
			"a member's peerDependencies":   `{"lockfileVersion": 3, "packages": {"packages/lib": {"name": "lib", "peerDependencies": ` + falsy + `}}}`,
		} {
			if result := parseNPM([]byte(data)); !unmodeled(result) || result.ErrorLine != 1 {
				t.Errorf("%s %s: %+v, want not modeled at line 1", name, falsy, result)
			}
		}
		if result := parseNPMHidden([]byte(`{"lockfileVersion": 3, "packages": ` + falsy + `}`)); !unmodeled(result) {
			t.Errorf("hidden lockfile, packages %s: %+v, want not modeled", falsy, result)
		}
	}
	for _, other := range []string{"true", "1", `"ab"`, "[]"} {
		if result := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": ` + other + `}`)); !unmodeled(result) {
			t.Errorf("version 1 dependencies %s: %q, %+v, want not modeled", other, briefs(result), result)
		}
	}
	for name, data := range map[string]string{
		"version 1 with packages": `{"lockfileVersion": 1, "packages": {"": {}, "node_modules/evil": {"version": "9.9.9"}}, ` +
			dependencies + `}`,
		"no version with packages":     `{"packages": {"node_modules/evil": {"version": "9.9.9"}}}`,
		"version 1 with packages true": `{"lockfileVersion": 1, "packages": true, ` + dependencies + `}`,
	} {
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
}

// TestPnpDataWithAByteOrderMarkIsUnmodeled: Yarn 4's split loader passes .pnp.data.json to
// JSON.parse, which refuses a leading byte order mark, and Yarn 2 and 3's require it, which
// removes one, so a data file with one is not modeled, and a mark at the start of a .pnp.cjs
// literal's state is malformed, as JSON.parse refuses it.
func TestPnpDataWithAByteOrderMarkIsUnmodeled(t *testing.T) {
	state := `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [[null, [[null, {"packageLocation": "./", "packageDependencies": [["a", "npm:1.0.0"]]}]]], ` +
		`["a", [["npm:1.0.0", {"packageLocation": "./", "packageDependencies": []}]]]]}`
	if result := parsePnpData([]byte(state)); result.Malformed || result.FormUnmodeled || len(result.Entries) != 1 {
		t.Fatalf("no mark: %q, %+v, want one package", briefs(result), result)
	}
	if result := parsePnpData([]byte("\xef\xbb\xbf" + state)); !unmodeled(result) {
		t.Errorf("a mark: %q, %+v, want not modeled", briefs(result), result)
	}
	script := "const RAW_RUNTIME_STATE =\n'\xef\xbb\xbf" + state + "';\n"
	if result := parsePnpScript([]byte(script)); !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("a mark in the script's state: %q, %+v, want malformed", briefs(result), result)
	}
}

// TestCorepackMarkerWithBytesThatAreNotUTF8IsUnmodeled: Corepack reads .corepack as UTF-8 text, as
// npm, pnpm and Yarn read their files, so a .corepack with a byte sequence that is not UTF-8 is not
// modeled at the line of the first, and its version is not listed.
func TestCorepackMarkerWithBytesThatAreNotUTF8IsUnmodeled(t *testing.T) {
	savedRead := readCorepackMarker
	t.Cleanup(func() { readCorepackMarker = savedRead })
	readCorepackMarker = func(string, string, string, fsscan.ReadOpts) ([]byte, error) {
		return []byte("{\"hash\": \"sha512.00\",\n\"x\": \"\xff\"}"), nil
	}
	found, finding, finished := corepackVersion("home", "owner", "dir", "pnpm", "9.0.0")
	if finished || finding == nil || finding.Code != warnLockfileFormUnmodeled || finding.Line != 2 || found.name != "" {
		t.Errorf("a .corepack with a byte that is not UTF-8: %+v, %+v, %v, want not modeled at line 2", found, finding, finished)
	}
}

// TestBunEmptyMemberNameCopiesAreNotWriterForms: Bun's reader takes "" as a member's name and
// would look its dependency up under `/<dependency>`, or `.//<dependency>` when a root dependency's
// entry is at "", but Bun's writer emits no key under a member named "", as its tree iterator
// refuses an empty folder name ("is not a valid folder name" in Tree.rs at bun-v1.4.5), so a file
// with such a key is not modeled. A member named "" whose dependency binds at the top level is read.
func TestBunEmptyMemberNameCopiesAreNotWriterForms(t *testing.T) {
	lock := func(entries string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"name": "root"},
		  "packages/a": {"name": "", "dependencies": {"lodash": "^4.17.20"}}},
		  "packages": {"lodash": ["lodash@4.17.21", "", {}, ""]` + entries + `}}`
	}
	for name, entries := range map[string]string{
		"a copy under the member":       `, "/lodash": ["lodash@4.17.20", "", {}, ""]`,
		"a copy under the unlinked one": `, "": ["x@9.0.0", "", {}, ""], ".//lodash": ["lodash@4.17.19", "", {}, ""]`,
	} {
		if result := parseBun([]byte(lock(entries))); !unmodeled(result) || result.ErrorLine != 3 {
			t.Errorf("%s: %q, %+v, want not modeled at line 3", name, briefs(result), result)
		}
	}
	result := parseBun([]byte(lock("")))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"lodash@4.17.21 direct_workspace/prod remote - -"}) {
		t.Errorf("the top-level copy: %q, want it direct", got)
	}
}

// TestBunLongWorkspaceNames: Bun's reader never joins the root's name with a dependency, so a root
// named with more bytes than a package name still declares its dependencies, and it joins a
// member's name in a path buffer whose size differs by platform, so a member named so is not
// modeled, while a member name of 214 bytes is read with its own copies.
func TestBunLongWorkspaceNames(t *testing.T) {
	long, longest := strings.Repeat("a", maxNameLen+1), strings.Repeat("b", maxNameLen)
	root := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {"name": "` + long + `",
	  "dependencies": {"lodash": "^4.17.21"}}}, "packages": {"lodash": ["lodash@4.17.21", "", {}, ""]}}`))
	clean(t, root)
	if got := briefs(root); !reflect.DeepEqual(got, []string{"lodash@4.17.21 direct_root/prod remote - -"}) {
		t.Errorf("a long root name: %q", got)
	}
	member := func(name string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {}, "packages/a": {"name": "` + name + `",
		  "dependencies": {"lodash": "^4.17.20"}}}, "packages": {"lodash": ["lodash@4.17.21", "", {}, ""],
		  "` + name + `/lodash": ["lodash@4.17.20", "", {}, ""]}}`
	}
	if result := parseBun([]byte(member(long))); !unmodeled(result) {
		t.Errorf("a long member name: %q, %+v, want not modeled", briefs(result), result)
	}
	read := parseBun([]byte(member(longest)))
	clean(t, read)
	want := []string{"lodash@4.17.20 direct_workspace/prod remote - -", "lodash@4.17.21 indirect/- remote - -"}
	if got := briefs(read); !reflect.DeepEqual(got, want) {
		t.Errorf("a member name of 214 bytes: %q, want %q", got, want)
	}
}

// TestBunLongRootNameCostsNoMemory: the root's declarations match the top-level keys, so a root
// name of 512 KiB is never joined with any of its 512 dependencies, and the parse stays within
// maxParseAllocation, as it does with a short name.
func TestBunLongRootNameCostsNoMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {"name": "` + strings.Repeat("a", 512<<10) +
		`", "optionalDependencies": {`)
	for index := range 512 {
		if index > 0 {
			data.WriteString(", ")
		}
		data.WriteString(`"d` + strconv.Itoa(index) + `": "*"`)
	}
	data.WriteString(`}}}, "packages": {"foo": ["foo@1.2.3", "", {}, ""]}}`)
	result, allocated := allocatedBy(parseBun, []byte(data.String()))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"foo@1.2.3 indirect/- remote - -"}) {
		t.Errorf("entries = %q", got)
	}
	if allocated > maxParseAllocation {
		t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
	}
}

// TestLongDeclaredNamesAreUnmodeled: npm, pnpm and Bun each bind a declared name longer than a
// package name, as an alias of a package whose name is in the grammar, without a check of its
// length, and Bun binds any declared text to the `packages` key of that text, so a file that
// declares such a name, or in a bun.lock a name outside the npm name grammar, is not modeled,
// while an alias of 214 bytes makes its package direct.
func TestLongDeclaredNamesAreUnmodeled(t *testing.T) {
	long, longest := strings.Repeat("a", maxNameLen+1), strings.Repeat("b", maxNameLen)
	bun := func(alias string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"` + alias + `": "npm:real@1.0.0"}}},
		  "packages": {"` + alias + `": ["real@1.0.0", "", {}, ""]}}`
	}
	npm := func(alias string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"` + alias + `": "npm:real@1.0.0"}},
		  "node_modules/` + alias + `": {"name": "real", "version": "1.0.0"}}}`
	}
	pnpm := func(alias string) string {
		return "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
			"      " + alias + ":\n        specifier: npm:real@1.0.0\n        version: real@1.0.0\n\n" +
			"packages:\n\n  real@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"snapshots:\n\n  real@1.0.0: {}\n"
	}
	pnpm54 := func(alias string) string {
		return "lockfileVersion: 5.4\n\nspecifiers:\n  " + alias + ": npm:real@1.0.0\n\ndependencies:\n  " +
			alias + ": /real/1.0.0\n\npackages:\n\n  /real/1.0.0:\n    resolution: {integrity: " + integrityA +
			"}\n    dev: false\n"
	}
	parsers := map[string]struct {
		parse func([]byte) parseResult
		data  func(string) string
	}{"bun.lock": {parseBun, bun}, "package-lock.json": {parseNPM, npm}, "pnpm-lock.yaml 9.0": {parsePnpm, pnpm},
		"pnpm-lock.yaml 5.4": {parsePnpm, pnpm54}}
	for name, format := range parsers {
		if result := format.parse([]byte(format.data(long))); !unmodeled(result) {
			t.Errorf("%s, an alias of 215 bytes: %q, %+v, want not modeled", name, briefs(result), result)
		}
		result := format.parse([]byte(format.data(longest)))
		if got := briefs(result); result.Malformed || result.FormUnmodeled || len(got) != 1 ||
			!strings.HasPrefix(got[0], "real@1.0.0 direct_root/prod ") {
			t.Errorf("%s, an alias of 214 bytes: %q, %+v, want real@1.0.0 direct_root/prod", name, got, result)
		}
	}
	for _, declared := range []string{"a/b", "Foo!", "_real"} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"` + declared + `": "npm:real@1.0.0"}}},
		  "packages": {"` + declared + `": ["real@1.0.0", "", {}, ""]}}`
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("bun.lock, a declared %q: %q, %+v, want not modeled", declared, briefs(result), result)
		}
	}
}

// TestBunCatalogPeerRange: Bun's reader takes the range of a `catalog:` peer from the catalog it names
// (resolve_range and locate in CatalogMap.rs at bun-v1.4.5), so the peer is read as one with that
// range written out: by the tree when the range is of the peer's own package and only that package
// has the name, and not modeled when it can be an alias or a source, in either spelling of the
// default catalog. Bun writes a major version alone in an override's key, as `is-number@6`.
func TestBunCatalogPeerRange(t *testing.T) {
	const six, seven = `"is-number": ["is-number@6.0.0", "", {}, ""]`, `, "x/is-number": ["is-number@7.0.0", "", {}, ""]`
	lock := func(peer, top, packages string) parseResult {
		return parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {"name": "app"},
		  "packages/w": {"name": "w", "peerDependencies": {"is-number": "` + peer + `"}}}, ` + top + `
		  "packages": {` + packages + `, "w": ["w@workspace:packages/w"], "x": ["x@1.0.0", "", {}, ""]}}`))
	}
	plain, source := `{"is-number": "^6.0.0"}`, `{"is-number": "npm:other@^6.0.0"}`
	for _, test := range []struct {
		peer, top, packages string
		unmodeled           bool
	}{
		{"catalog:", `"catalog": ` + plain + `,`, six, false},
		{"catalog: ", `"catalog": ` + plain + `,`, six, false},
		{"catalog:", `"catalogs": {"default": ` + plain + `},`, six, false},
		{"catalog:g", `"catalog": ` + source + `, "catalogs": {"g": ` + plain + `},`, six, false},
		{"catalog:", ``, six, false},
		{"^6.0.0", `"overrides": {"is-number@6": {".": "6.0.0"}, "x@1.0": {".": "1.0.0"}},`, six, false},
		{"catalog:", `"catalog": ` + plain + `,`, six + seven, true},
		{"catalog:", `"catalog": ` + source + `,`, six, true},
		{"catalog:default", `"catalog": ` + source + `,`, six, true},
		{"catalog:", `"catalogs": {"default": ` + source + `},`, six, true},
		{"catalog: g", `"catalogs": {"g": {"is-number": "github:o/is-number"}},`, six, true},
	} {
		got := lock(test.peer, test.top, test.packages)
		if got.FormUnmodeled != test.unmodeled || got.Malformed ||
			!test.unmodeled && (len(got.Entries) != 2 || got.Entries[0].Relationship != relationshipDirectWorkspace ||
				got.Entries[0].DependencyType != dependencyTypePeer) {
			t.Errorf("%q with %s and %s: %q, unmodeled %t, want unmodeled %t", test.peer, test.top, test.packages,
				briefs(got), got.FormUnmodeled, test.unmodeled)
		}
	}
}

// TestBunNullGroupPastTheNameCap: a member with a null dependency group, which Bun's writer never
// writes, makes the file not modeled past the declared-name cap too, whether or not a later member
// has its name.
func TestBunNullGroupPastTheNameCap(t *testing.T) {
	lock := func(members string) string {
		var data strings.Builder
		// Bun leaves an optional dependency with no package unresolved and reads the file.
		data.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {"optionalDependencies": {`)
		for index := range maxRecordsPerFile {
			if index > 0 {
				data.WriteString(", ")
			}
			data.WriteString(`"d` + strconv.Itoa(index) + `": "1.0.0"`)
		}
		data.WriteString(`}}` + members + `}, "packages": {}}`)
		return data.String()
	}
	replaced := lock(`, "packages/a": {"name": "w", "dependencies": null}, "packages/b": {"name": "w", "dependencies": {}}`)
	if result := parseBun([]byte(replaced)); !unmodeled(result) {
		t.Errorf("a refused member and a later one: %+v, want not modeled", result)
	}
	alone := lock(`, "packages/a": {"name": "w", "dependencies": null}`)
	if result := parseBun([]byte(alone)); !unmodeled(result) {
		t.Errorf("a refused member alone: %+v, want not modeled", result)
	}
}

// TestBunRequiredPeersBoundByVersion: Bun's reader binds a required peer of the root or a member
// to a member of that name whose version the range satisfies, then to a package of that name whose
// version satisfies it, before the key the tree gives, and the table does not evaluate a range, so
// a file with a required peer whose name has another registry entry than the one at the tree's key,
// or a member, or whose range can be an alias or a git source, is not modeled. A `catalog:` range is
// the catalog's, and one with no entry there matches no package, so Bun binds it by the tree. An
// optional peer, a `workspace:` range and a name whose every entry is of the package at the tree's
// key are read by the tree. Bun writes `bundled` and `optionalPeers` per path
// (write_package_info_object in bun.lock.rs at bun-v1.4.5), so copies that differ only there are of
// one package.
func TestBunRequiredPeersBoundByVersion(t *testing.T) {
	lock := func(root, members, packages string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", ` + root + `}` + members + `},
		  "packages": {` + packages + `}}`
	}
	six, seven := `"is-number": ["is-number@6.0.0", "", {}, ""]`, `["is-number@7.0.0", "", {}, ""]`
	backslash := string(rune(92))
	tree := six + `, "is-odd": ["is-odd@3.0.1", "", {"dependencies": {"is-number": "^6.0.0"}}, ""],
	  "fill-range": ["fill-range@7.1.1", "", {"dependencies": {"is-number": "^7.0.0"}}, ""],
	  "fill-range/is-number": ` + seven
	deps := `"dependencies": {"is-odd": "3.0.1", "fill-range": "7.1.1"}`
	for name, data := range map[string]string{
		"two versions": lock(deps+`, "peerDependencies": {"is-number": "^7.0.0"}`, "", tree),
		"one copy, nested only": lock(`"peerDependencies": {"is-number": "^7.0.0"}`, "",
			`"fill-range/is-number": `+seven),
		"an alias range":   lock(`"peerDependencies": {"is-number": "npm:is-number@^6.0.0"}`, "", six),
		"a git range":      lock(`"peerDependencies": {"is-number": "github:o/is-number"}`, "", six),
		"an escaped range": lock(`"peerDependencies": {"is-number": "`+backslash+`u005e6.0.0"}`, "", six),
		"a member of the name": lock(`"peerDependencies": {"is-number": "^6.0.0"}`,
			`, "packages/n": {"name": "is-number", "version": "6.0.0"}`, `"app/is-number": `+seven+`, `+six),
		"a member's peer with its own copy": lock(``,
			`, "packages/w": {"name": "w", "peerDependencies": {"is-number": "^6.0.0"}}`, `"w/is-number": `+seven+`, `+six),
	} {
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"one copy": {lock(`"devDependencies": {"is-number": "^6.0.0"}, "peerDependencies": {"is-number": "^6.0.0"}`, "", six),
			[]string{"is-number@6.0.0 direct_root/peer remote - -"}},
		"two copies written alike": {lock(`"peerDependencies": {"is-number": "^7.0.0"}`, "",
			`"is-number": `+seven+`, "fill-range/is-number": `+seven),
			[]string{"is-number@7.0.0 direct_root/peer remote - -"}},
		"a bundled copy": {lock(`"dependencies": {"bar": "1.0.0"}, "peerDependencies": {"is-number": "7.0.0"}`, "",
			`"bar": ["bar@1.0.0", "", {"dependencies": {"is-number": "7.0.0"}}, ""], "is-number": `+seven+
				`, "bar/is-number": ["is-number@7.0.0", "", {"bundled": true}, ""]`),
			[]string{"bar@1.0.0 direct_root/prod remote - -", "is-number@7.0.0 direct_root/peer remote - -"}},
		"a copy with an unbound peer": {lock(`"dependencies": {"bar": "1.0.0"}, "peerDependencies": {"foo": "1.0.0"}`, "",
			`"bar": ["bar@1.0.0", "", {"dependencies": {"foo": "1.0.0"}}, ""],
			  "foo": ["foo@1.0.0", "", {"peerDependencies": {"p": "*"}, "optionalPeers": ["p"]}, ""],
			  "bar/foo": ["foo@1.0.0", "", {"peerDependencies": {"p": "*"}}, ""], "bar/p": ["p@1.0.0", "", {}, ""]`),
			[]string{"bar@1.0.0 direct_root/prod remote - -", "foo@1.0.0 direct_root/peer remote - -",
				"p@1.0.0 indirect/- remote - -"}},
		"an optional peer": {lock(deps+`, "peerDependencies": {"is-number": "^7.0.0"}, "optionalPeers": ["is-number"]`, "", tree),
			[]string{"fill-range@7.1.1 direct_root/prod remote - -", "is-number@6.0.0 direct_root/peer remote - -",
				"is-number@7.0.0 indirect/- remote - -", "is-odd@3.0.1 direct_root/prod remote - -"}},
		"a workspace range": {lock(`"peerDependencies": {"is-number": "workspace:*"}`, "", six+`, "fill-range/is-number": `+seven),
			[]string{"is-number@6.0.0 direct_root/peer remote - -", "is-number@7.0.0 indirect/- remote - -"}},
		"no copy": {lock(`"peerDependencies": {"is-even": "^1.0.0"}`, "", six), []string{"is-number@6.0.0 indirect/- remote - -"}},
		"an alias at the key": {lock(`"peerDependencies": {"is-number": "^6.0.0"}`, "",
			`"is-number": ["other@6.0.0", "", {}, ""]`), []string{"other@6.0.0 direct_root/peer remote - -"}},
	} {
		result := parseBun([]byte(testCase.data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: %q, want %q", name, got, testCase.want)
		}
	}
}

// TestBunManyPeersOfOneLongEntryCompareItOnce: each required peer's name and key is compared with
// the first entry of its name once, so 1,000 or 20,000 members that each declare a peer whose key
// holds a 7 MiB entry written like an earlier copy cost one comparison of it, and a file of 20,000
// is read.
func TestBunManyPeersOfOneLongEntryCompareItOnce(t *testing.T) {
	long := `["x@1.0.0", "", {"os": "` + strings.Repeat("a", 7<<20) + `"}, ""]`
	packages := map[string][]byte{"a/x": []byte(long), "x": []byte(long)}
	for _, members := range []int{1000, 20000} {
		peers := make([]bunPeer, members)
		for index := range peers {
			peers[index] = bunPeer{name: "x", key: "x"}
		}
		copies := bunPeerCopies(peers)
		copies.add("x", packages["a/x"])
		copies.add("x", packages["x"])
		bound, comparisons := bunPeersBound(peers, copies, packages, func(string) bool { return false })
		if !bound || comparisons != 1 {
			t.Errorf("%d peers: bound %v after %d comparisons, want bound after 1", members, bound, comparisons)
		}
	}
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {}`)
	for index := range 20000 {
		data.WriteString(`, "p/` + strconv.Itoa(index) + `": {"name": "w` + strconv.Itoa(index) +
			`", "peerDependencies": {"x": "1.0.0"}}`)
	}
	entry := `["x@1.0.0", "", {"os": "` + strings.Repeat("a", 7<<20) + `"}, ""]`
	data.WriteString(`}, "packages": {"a/x": ` + entry + `, "x": ` + entry + `}}`)
	start := time.Now()
	result := parseBun([]byte(data.String()))
	if elapsed := time.Since(start); elapsed > hangLimit {
		t.Errorf("parse took %v", elapsed)
	}
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"x@1.0.0 direct_workspace/peer remote - -"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestNPMDependencyMapOrPackagesNotAnObjectIsNotModeled: arborist walks a dependency map or a
// `packages` that is neither an object nor a value JavaScript reads as false with Object.entries,
// which makes an edge or an entry for each index of a string or an array and none of `true`, a
// number or an empty array. npm copies a dependency map from a package.json as it is there when
// JavaScript reads it as true, a non-empty one for every map but a top node's devDependencies, so
// a map of `true` or a number, or an empty devDependencies array, declares nothing and the file
// is read. Any other such value is not modeled rather than malformed, and nothing is listed.
func TestNPMDependencyMapOrPackagesNotAnObjectIsNotModeled(t *testing.T) {
	groups := []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
	project := func(group, value string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"` + group + `": ` + value + `},
		  "node_modules/0": {"version": "2.0.0"}, "node_modules/kept": {"version": "1.2.3"}}}`
	}
	member := func(group, value string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/lib"]},
		  "packages/lib": {"name": "lib", "` + group + `": ` + value + `},
		  "node_modules/lib": {"resolved": "packages/lib", "link": true},
		  "node_modules/kept": {"version": "1.2.3"}}}`
	}
	for _, value := range []string{`"0"`, `["kept"]`, "[]", "0"} {
		for _, group := range groups {
			if value == "[]" && group == "devDependencies" {
				continue
			}
			if result := parseNPM([]byte(project(group, value))); !unmodeled(result) {
				t.Errorf("project %s %s: %q, %+v, want not modeled", group, value, briefs(result), result)
			}
			if result := parseNPM([]byte(member(group, value))); !unmodeled(result) {
				t.Errorf("member %s %s: %q, %+v, want not modeled", group, value, briefs(result), result)
			}
		}
	}
	for _, value := range []string{"true", "1", "-2.5"} {
		for _, group := range groups {
			result := parseNPM([]byte(project(group, value)))
			clean(t, result)
			if got := briefs(result); !reflect.DeepEqual(got, []string{"0@2.0.0 indirect/prod - - -", "kept@1.2.3 indirect/prod - - -"}) {
				t.Errorf("project %s %s: %q, want both indirect", group, value, got)
			}
			result = parseNPM([]byte(member(group, value)))
			clean(t, result)
			if got := briefs(result); !reflect.DeepEqual(got, []string{"kept@1.2.3 indirect/prod - - -"}) {
				t.Errorf("member %s %s: %q, want kept indirect", group, value, got)
			}
		}
	}
	result := parseNPM([]byte(project("devDependencies", "[]")))
	clean(t, result)
	if got := briefs(result); len(got) != 2 {
		t.Errorf("project devDependencies []: %q, want both listed", got)
	}
	for _, value := range []string{`"0"`, `["kept"]`, "[]", "true", "1"} {
		if result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": ` + value + `}`)); !unmodeled(result) {
			t.Errorf("packages %s: %+v, want not modeled", value, result)
		}
		if result := parseNPMHidden([]byte(`{"lockfileVersion": 3, "packages": ` + value + `}`)); !unmodeled(result) {
			t.Errorf("hidden lockfile, packages %s: %+v, want not modeled", value, result)
		}
	}
}

// TestDeepJSONTheToolReadsIsNotModeled: npm's JSON.parse, Yarn's Plug'n'Play loader, Corepack
// and Bun's JSON reader read a document nested deeper than maxJSONDepth, so one that is valid
// JSON is not modeled rather than malformed, and so is one past the depth Go's decoder checks
// whose strings and brackets close. A deep document with a syntax error is malformed at its line.
// npm writes a version 1 `dependencies` tree two levels deeper for each node_modules level, so a
// package 64 levels down is past the bound, and one 33 to 63 levels down is past the walk and
// counted.
func TestDeepJSONTheToolReadsIsNotModeled(t *testing.T) {
	nested := func(levels int) string {
		return strings.Repeat(`{"a": {"version": "1.0.0", "dependencies": `, levels) + "{}" + strings.Repeat("}}", levels)
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": ` + nested(63) + `}`)); result.FormUnmodeled ||
		result.Malformed || len(result.Entries) != 1 || result.Dropped != 1 {
		t.Errorf("a version 1 tree 63 levels deep: %+v, want a@1.0.0 read and the levels past 32 counted", result)
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": ` + nested(64) + `}`)); !unmodeled(result) {
		t.Errorf("a version 1 tree 64 levels deep: %+v, want not modeled", result)
	}
	past := strings.Repeat("[", decoderMaxDepth+1) + strings.Repeat("]", decoderMaxDepth+1)
	if result := parseNPM([]byte(`{"lockfileVersion": 3, "x": ` + past + `, "packages": {}}`)); !unmodeled(result) {
		t.Errorf("past the decoder's depth: %+v, want not modeled", result)
	}
	broken := "{\"lockfileVersion\": 3, \"x\": " + strings.Repeat("[", maxJSONDepth) + "\n1 2" + strings.Repeat("]", maxJSONDepth) + "}"
	if result := parseNPM([]byte(broken)); !result.Malformed || result.ErrorLine != 2 {
		t.Errorf("a deep document with a syntax error: %+v, want malformed at line 2", result)
	}
	unclosed := `{"lockfileVersion": 3, "x": ` + strings.Repeat("[", decoderMaxDepth+1)
	if result := parseNPM([]byte(unclosed)); !result.Malformed {
		t.Errorf("an unclosed document past the decoder's depth: %+v, want malformed", result)
	}
	deep := strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth)
	bunLock := func(extra string) []byte {
		return []byte(`{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}, "x": ` + extra + `}`)
	}
	for name, extra := range map[string]string{"nested deep": deep, "past the decoder's depth": past} {
		if result := parseBun(bunLock(extra)); !unmodeled(result) {
			t.Errorf("bun.lock %s: %+v, want not modeled", name, result)
		}
	}
	if result := parseBun(bunLock(strings.Repeat("[", decoderMaxDepth+1))); !result.Malformed {
		t.Errorf("an unclosed bun.lock past the decoder's depth: %+v, want malformed", result)
	}
	if result := parsePnpData([]byte(`{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [], "x": ` + deep + `}`)); !unmodeled(result) {
		t.Errorf(".pnp.data.json nested deep: %+v, want not modeled", result)
	}
	if result := parsePnpScript([]byte("return hydrateRuntimeState({\"ignorePatternData\": null, \"fallbackExclusionList\": [], \"fallbackPool\": [], \"packageRegistryData\": [], \"x\": " + deep + "});")); !unmodeled(result) {
		t.Errorf(".pnp.cjs nested deep: %+v, want not modeled", result)
	}
	owner, sid := testutil.Account()
	if runtime.GOOS == "windows" {
		owner = sid
	}
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "yarn", "4.5.0", corepackMarkerFile), `{"x": `+deep+`, "hash": "sha512.00"}`)
	if _, finding, finished := corepackVersion(home, owner, filepath.Join("yarn", "4.5.0"), "yarn", "4.5.0"); finished ||
		finding == nil || finding.Code != warnLockfileFormUnmodeled {
		t.Errorf(".corepack nested deep: finished %v, finding %+v, want not modeled", finished, finding)
	}
}

// TestNPMLockfileVersionZeroIsUnsupported: arborist reads a lockfileVersion of 0 as it reads none
// (`data.lockfileVersion && ...` in Shrinkwrap.load at v12.2.3), and npm never writes it, so a
// version written as 0, whatever the file's layout, is outside 1 to 4 and unsupported, while a
// file with no version or a null one is read as version 1.
func TestNPMLockfileVersionZeroIsUnsupported(t *testing.T) {
	for _, data := range []string{
		`{"lockfileVersion": 0, "dependencies": {"a": {"version": "1.0.0"}}}`,
		`{"lockfileVersion": 0, "packages": {"node_modules/a": {"version": "1.0.0"}}}`,
		`{"lockfileVersion": -0, "dependencies": {"a": {"version": "1.0.0"}}}`,
	} {
		if result := parseNPM([]byte(data)); !result.Unsupported || result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported", data, result)
		}
	}
	if result := parseNPMHidden([]byte(`{"lockfileVersion": 0, "packages": {"node_modules/a": {"version": "1.0.0"}}}`)); !result.Unsupported {
		t.Errorf("the hidden lockfile at version 0: %+v, want unsupported", result)
	}
	for _, data := range []string{
		`{"dependencies": {"a": {"version": "1.0.0"}}}`,
		`{"lockfileVersion": null, "dependencies": {"a": {"version": "1.0.0"}}}`,
	} {
		result := parseNPM([]byte(data))
		clean(t, result)
		if len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want a read", data, result)
		}
	}
}

// TestNPMPackageJSONNameAndVersionCopiedAsTheyAreAreRead: npm 12.2.3 copies the project's
// `name` and `version`, and a workspace member's or link target's, from package.json as they are
// there when JavaScript reads them as true, so `"version": 1` gives that number in the lockfile's
// top level and project entry and in the hidden lockfile's top level (metaFromNode and
// #buildLegacyLockfile in arborist's shrinkwrap.js). The file is read and the value is not: a
// link target with such a name is counted, and one with such a version has none, so it is skipped
// as a target with no version is. A value npm does not write there, such as 0, false or an empty
// object as an entry's version, is still not modeled.
func TestNPMPackageJSONNameAndVersionCopiedAsTheyAreAreRead(t *testing.T) {
	declared := `"dependencies": {"is-number": "7.0.0"}`
	installed := `"node_modules/is-number": {"version": "7.0.0", "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", "integrity": "` + integrityA + `"}`
	want := []string{"is-number@7.0.0 direct_root/prod remote registry.npmjs.org ++"}
	written := `{"name": "example", "version": 1, "lockfileVersion": 3, "requires": true, "packages": {
	  "": {"name": "example", "version": 1, ` + declared + `}, ` + installed + `}}`
	result := parseNPM([]byte(written))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("a numeric project version: %q, want %q", got, want)
	}
	hidden := `{"name": "example", "version": 1, "lockfileVersion": 3, "requires": true, "packages": {` + installed + `}}`
	result = parseNPMHidden([]byte(hidden))
	clean(t, result)
	if got := briefs(result); len(got) != 1 || !strings.HasPrefix(got[0], "is-number@7.0.0 ") {
		t.Errorf("a numeric project version in the hidden lockfile: %q, want is-number@7.0.0", got)
	}
	legacy := `{"name": 5, "version": true, "lockfileVersion": 1, "requires": true, "dependencies": {"is-number": {"version": "7.0.0"}}}`
	result = parseNPM([]byte(legacy))
	clean(t, result)
	if got := briefs(result); len(got) != 1 || !strings.HasPrefix(got[0], "is-number@7.0.0 ") {
		t.Errorf("version 1 with a name and version that are not strings: %q, want is-number@7.0.0", got)
	}
	for _, copied := range []string{`"name": 5`, `"name": {}`, `"version": true`, `"version": [1]`,
		`"version": {"major": 1}`, `"version": -1.5`, `"name": "", "version": ""`} {
		data := `{` + strings.ReplaceAll(copied, ": ", ":") + `, "lockfileVersion": 3, "packages": {"": {` + copied + `, ` + declared + `}, ` + installed + `}}`
		result := parseNPM([]byte(data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", copied, got, want)
		}
	}
	// npm writes `lock.version = node.version` for a version JavaScript reads as true, an empty
	// object included, and metaFieldFromPkg skips an empty object or array in an entry.
	top := `{"version": {}, "lockfileVersion": 3, "packages": {"": {` + declared + `}, ` + installed + `}}`
	if result := parseNPM([]byte(top)); result.FormUnmodeled || len(result.Entries) != 1 {
		t.Errorf("a top-level version of {}: %+v, want read", result)
	}
	for _, refused := range []string{`"version": 0`, `"version": false`, `"version": null`, `"name": 0`,
		`"version": {}`, `"version": []`} {
		project := "{\"lockfileVersion\": 3, \"packages\": {\n\"\": {" + refused + ", " + declared + "}, " + installed + "}}"
		if result := parseNPM([]byte(project)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("project entry %s: %+v, want not modeled at line 2", refused, result)
		}
	}
	for _, refused := range []string{`"version": 0`, `"name": false`} {
		top := "{\"lockfileVersion\": 3,\n" + refused + ", \"packages\": {\"\": {" + declared + "}, " + installed + "}}"
		if result := parseNPM([]byte(top)); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("top level %s: %+v, want not modeled at line 2", refused, result)
		}
	}
	member := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/lib"], "dependencies": {"lib": "*"}},
	  "packages/lib": {"name": 7, "version": 1, "dependencies": {"is-number": "7.0.0"}},
	  "node_modules/lib": {"resolved": "packages/lib", "link": true}, ` + installed + `}}`
	result = parseNPM([]byte(member))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"is-number@7.0.0 direct_workspace/prod remote registry.npmjs.org ++"}) {
		t.Errorf("a member with a numeric name and version: %q", got)
	}
	target := func(fields string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"local": "file:../local", "is-number": "7.0.0"}},
		  "node_modules/local": {"resolved": "../local", "link": true}, "../local": {` + fields + `}, ` + installed + `}}`
	}
	result = parseNPM([]byte(target(`"name": "local", "version": 1`)))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("a link target with a numeric version: %q, want %q", got, want)
	}
	result = parseNPM([]byte(target(`"name": 5, "version": "1.0.0"`)))
	if got := briefs(result); result.FormUnmodeled || result.Dropped != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("a link target with a numeric name: %q, %+v, want %q and one dropped", got, result, want)
	}
}

// TestNPMInstalledPackageJSONValuesCopiedAsTheyAreAreDropped: npm copies an installed package's
// `name`, `version` and dependency maps from its package.json as they are there too, and
// `npm shrinkwrap` writes the tree it loads from node_modules (metaFromNode and
// #buildLegacyLockfile in arborist's shrinkwrap.js at v12.2.3 and v11.6.4). An entry whose name or
// version is not a string is counted in entries_dropped and the rest of the file is listed, and a
// dependency map arborist loads, which the table does not read, is taken. A value npm does not
// write, such as an empty object as a `packages` version, or a map arborist refuses, with a spec
// that is not a string, is still not modeled.
func TestNPMInstalledPackageJSONValuesCopiedAsTheyAreAreDropped(t *testing.T) {
	keys := func(result parseResult) []string {
		var out []string
		for _, entry := range briefs(result) {
			out = append(out, strings.Fields(entry)[0])
		}
		return out
	}
	// The npm-shrinkwrap.json npm 11.6.4 writes from an installed `bad` whose package.json has
	// `"name": 7`, beside an unrelated `good`.
	written := `{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/bad":{"name":7,"version":"2.3.4","extraneous":true},"node_modules/good":{"version":"1.2.3","extraneous":true}}}`
	result := parseNPM([]byte(written))
	if got := keys(result); result.FormUnmodeled || result.Dropped != 1 || !reflect.DeepEqual(got, []string{"good@1.2.3"}) {
		t.Errorf("a numeric installed name: %q, %+v, want good@1.2.3 and one dropped", got, result)
	}
	installed := func(fields string) string {
		return `{"name": "app", "lockfileVersion": 3, "requires": true, "packages": {"": {"name": "app"},
		  "node_modules/bad": {` + fields + `}, "node_modules/good": {"version": "1.2.3"}}}`
	}
	for _, fields := range []string{`"name": {}, "version": "2.3.4"`, `"name": true, "version": "2.3.4"`,
		`"version": 7`, `"version": [2]`, `"version": {"major": 2}`, `"version": true`} {
		for name, parse := range map[string]func([]byte) parseResult{"lockfile": parseNPM, "hidden": parseNPMHidden} {
			data := installed(fields)
			if name == "hidden" {
				data = strings.Replace(data, `"": {"name": "app"},`, "", 1)
			}
			result := parse([]byte(data))
			if got := keys(result); result.FormUnmodeled || result.Dropped != 1 || !reflect.DeepEqual(got, []string{"good@1.2.3"}) {
				t.Errorf("%s %s: %q, %+v, want good@1.2.3 and one dropped", name, fields, got, result)
			}
		}
	}
	for _, fields := range []string{`"version": "2.3.4", "dependencies": "abc"`,
		`"version": "2.3.4", "dependencies": ["a", "b"]`, `"version": "2.3.4", "optionalDependencies": {"": "1.0.0"}`,
		`"version": "2.3.4", "peerDependencies": "x"`, `"version": "2.3.4", "devDependencies": []`} {
		result := parseNPM([]byte(installed(fields)))
		clean(t, result)
		if got := keys(result); !reflect.DeepEqual(got, []string{"bad@2.3.4", "good@1.2.3"}) {
			t.Errorf("%s: %q, want bad@2.3.4 and good@1.2.3", fields, got)
		}
	}
	for _, fields := range []string{`"version": {}`, `"version": []`, `"version": 0`, `"name": false`,
		`"version": "2.3.4", "dependencies": {"a": 1}`, `"version": "2.3.4", "dependencies": [1]`,
		`"version": "2.3.4", "dependencies": ""`, `"version": "2.3.4", "dependencies": []`} {
		if result := parseNPM([]byte(installed(fields))); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", fields, result)
		}
	}
	// #buildLegacyLockfile writes the installed version, of any type JavaScript reads as true, in
	// version 1 and in a version 2 file's `dependencies`, and an edge's name in `requires`.
	legacy := `{"name": "app", "lockfileVersion": 1, "requires": true, "dependencies": {
	  "bad": {"version": 7, "requires": {"": "1.0.0"}, "dependencies": {"inner": {"version": "1.0.0"}}},
	  "empty": {"version": {}}, "good": {"version": "1.2.3"}}}`
	result = parseNPM([]byte(legacy))
	if got := keys(result); result.FormUnmodeled || result.Dropped != 2 || !reflect.DeepEqual(got, []string{"good@1.2.3", "inner@1.0.0"}) {
		t.Errorf("version 1 with versions that are not strings: %q, %+v, want good and inner and two dropped", got, result)
	}
	both := `{"name": "app", "lockfileVersion": 2, "requires": true, "packages": {"": {"name": "app"},
	  "node_modules/bad": {"version": 7}, "node_modules/good": {"version": "1.2.3"}},
	  "dependencies": {"bad": {"version": 7}, "good": {"version": "1.2.3"}}}`
	result = parseNPM([]byte(both))
	if got := keys(result); result.FormUnmodeled || result.Dropped != 1 || !reflect.DeepEqual(got, []string{"good@1.2.3"}) {
		t.Errorf("version 2 with a numeric version: %q, %+v, want good@1.2.3 and one dropped", got, result)
	}
	for _, refused := range []string{`{"version": 0}`, `{"version": "1.0.0", "requires": {"a": 1}}`} {
		data := `{"lockfileVersion": 1, "dependencies": {"bad": ` + refused + `, "good": {"version": "1.2.3"}}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("version 1 entry %s: %+v, want not modeled", refused, result)
		}
	}
}

// TestNPMCopiedResolvedAndIntegrityAreDropped: npm 7 to 10 copy an installed package's
// `_resolved` and `_integrity` from its package.json, which read-package-json-fast keeps, into the
// entry's `resolved` and `integrity` whenever JavaScript reads them as true, an empty object
// included (the Node constructor in arborist's node.js, and metaFromNode and #buildLegacyLockfile
// in shrinkwrap.js, at v10.9.4), and npm 11 and 12 keep such a value from a lockfile they load
// (#loadNode in load-virtual.js at v12.2.3). The entry is listed and a value that is not a string
// is counted in values_dropped: an integrity record is still recorded, and a location gives no
// kind or host. Such an entry under node_modules that a link names is listed by its own key, as one
// with a string record is. A link's resolved, which npm writes as a path, a value npm does not
// write, such as false or 0, and a `resolved` object npm-package-arg can read as a spec are still
// not modeled.
func TestNPMCopiedResolvedAndIntegrityAreDropped(t *testing.T) {
	installed := func(fields string) string {
		return `{"name": "app", "lockfileVersion": 3, "requires": true, "packages": {"": {"name": "app", "dependencies": {"bad": "^2.0.0"}},
		  "node_modules/bad": {"version": "2.3.4"` + fields + `}, "node_modules/good": {"version": "1.2.3"}}}`
	}
	registry := `, "resolved": "https://registry.npmjs.org/bad/-/bad-2.3.4.tgz"`
	for _, value := range []string{"5", "true", "[1]", "[]", "{}", `{"sha512": "x"}`} {
		for _, test := range []struct {
			fields, want string
			dropped      int
		}{
			{registry + `, "integrity": ` + value, "bad@2.3.4 direct_root/prod remote registry.npmjs.org +", 1},
			{`, "resolved": ` + value + `, "integrity": "` + integrityA + `"`, "bad@2.3.4 direct_root/prod - - ++", 1},
			{`, "resolved": ` + value + `, "integrity": ` + value, "bad@2.3.4 direct_root/prod - - +", 2},
		} {
			want := []string{test.want, "good@1.2.3 indirect/prod - - -"}
			result := parseNPM([]byte(installed(test.fields)))
			if got := briefs(result); result.FormUnmodeled || result.Dropped != 0 || result.DroppedValues != test.dropped || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %q, %+v, want %q and %d dropped values", test.fields, got, result, want, test.dropped)
			}
			hidden := strings.Replace(installed(test.fields), `"": {"name": "app", "dependencies": {"bad": "^2.0.0"}},`, "", 1)
			for index := range want {
				want[index] = strings.NewReplacer("direct_root/", "-/", "indirect/", "-/").Replace(want[index])
			}
			result = parseNPMHidden([]byte(hidden))
			if got := briefs(result); result.FormUnmodeled || result.Dropped != 0 || result.DroppedValues != test.dropped || !reflect.DeepEqual(got, want) {
				t.Errorf("hidden %s: %q, %+v, want %q and %d dropped values", test.fields, got, result, want, test.dropped)
			}
		}
	}
	// Two copies with records that are not strings at one location are one row, counted once.
	copies := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"bad": "^2.0.0", "x": "^1.0.0"}},
	  "node_modules/bad": {"version": "2.3.4"` + registry + `, "integrity": 5},
	  "node_modules/x": {"version": "1.0.0"},
	  "node_modules/x/node_modules/bad": {"version": "2.3.4"` + registry + `, "integrity": true}}}`
	result := parseNPM([]byte(copies))
	want := []string{"bad@2.3.4 direct_root/prod remote registry.npmjs.org +", "x@1.0.0 direct_root/prod - - -"}
	if got := briefs(result); result.FormUnmodeled || result.Dropped != 0 || result.DroppedValues != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("two copies: %q, %+v, want %q and one dropped value", got, result, want)
	}
	link := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:node_modules/foo"}},
	  "node_modules/a": {"link": true, "resolved": "node_modules/foo"}, "node_modules/foo": {"version": "1.0.0", "integrity": 5}}}`
	result = parseNPM([]byte(link))
	want = []string{"foo@1.0.0 direct_root/prod - - +"}
	if got := briefs(result); result.FormUnmodeled || result.Dropped != 0 || result.DroppedValues != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("a link to a copied record: %q, %+v, want %q and one dropped value", got, result, want)
	}
	legacy := `{"name": "app", "lockfileVersion": 1, "requires": true, "dependencies": {
	  "bad": {"version": "2.3.4", "resolved": 5, "integrity": true, "dependencies": {"inner": {"version": "1.0.0", "integrity": {}}}},
	  "good": {"version": "1.2.3", "resolved": [], "integrity": "` + integrityA + `"}}}`
	result = parseNPM([]byte(legacy))
	want = []string{"bad@2.3.4 -/prod - - +", "good@1.2.3 -/prod - - ++", "inner@1.0.0 -/prod - - +"}
	if got := briefs(result); result.FormUnmodeled || result.Dropped != 0 || result.DroppedValues != 4 || !reflect.DeepEqual(got, want) {
		t.Errorf("version 1: %q, %+v, want %q and four dropped values", got, result, want)
	}
	for _, fields := range []string{`, "integrity": false`, `, "integrity": 0`, `, "integrity": null`,
		`, "resolved": 0`, `, "resolved": null`, `, "resolved": {"raw": 5}`, `, "resolved": {"name": "a", "rawSpec": "b"}`} {
		if result := parseNPM([]byte(installed(fields))); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", fields, result)
		}
	}
	linked := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:node_modules/foo"}},
	  "node_modules/a": {"link": true, "resolved": 5}, "node_modules/foo": {"version": "1.0.0"}}}`
	if result := parseNPM([]byte(linked)); !unmodeled(result) {
		t.Errorf("a link whose resolved is a number: %+v, want not modeled", result)
	}
	for _, refused := range []string{`{"version": "1.0.0", "integrity": false}`, `{"version": "1.0.0", "resolved": 0}`,
		`{"version": "1.0.0", "resolved": {"raw": "x"}}`} {
		data := `{"lockfileVersion": 1, "dependencies": {"bad": ` + refused + `, "good": {"version": "1.2.3"}}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("version 1 entry %s: %+v, want not modeled", refused, result)
		}
	}
}

// TestNPMEntryArboristLoadsAsItIsIsNotModeled: arborist loads the project, a workspace member or a
// link target entry as it is, reading each flag with `!!` (#loadNode in load-virtual.js), so an
// entry there with a field of a type npm does not write, or an array, is not refused by npm, and
// the file is not modeled rather than malformed.
func TestNPMEntryArboristLoadsAsItIsIsNotModeled(t *testing.T) {
	for name, data := range map[string]string{
		"a root flag of a type":    `{"lockfileVersion": 3, "packages": {"": {"name": "app", "dev": "yes"}, "node_modules/a": {"version": "1.0.0"}}}`,
		"a member array":           `{"lockfileVersion": 3, "packages": {"packages/lib": [], "node_modules/a": {"version": "1.0.0"}}}`,
		"a member integrity false": `{"lockfileVersion": 3, "packages": {"packages/lib": {"integrity": false}, "node_modules/a": {"version": "1.0.0"}}}`,
	} {
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %+v, want not modeled", name, result)
		}
	}
}

// TestBunVersionIntegerOutsideUint32IsMalformed: Bun's reader refuses a lockfileVersion outside 0
// to 4294967295 as an invalid version before it compares it with the versions it reads
// (bun.lock.rs at bun-v1.4.5), so such an integer is malformed, and one from 4 to 4294967295 is
// unsupported. Bun reads `-0` as version 0, which its writer writes as `0`, so `-0` is not modeled.
func TestBunVersionIntegerOutsideUint32IsMalformed(t *testing.T) {
	body := `, "workspaces": {"": {}}, "packages": {}}`
	for _, version := range []string{"-1", "4294967296", "99999999999999999999"} {
		if result := parseBun([]byte(`{"lockfileVersion": ` + version + body)); !result.Malformed || result.Unsupported {
			t.Errorf("lockfileVersion %s: %+v, want malformed", version, result)
		}
	}
	for _, version := range []string{"4", "4294967295"} {
		if result := parseBun([]byte(`{"lockfileVersion": ` + version + body)); !result.Unsupported || result.Malformed {
			t.Errorf("lockfileVersion %s: %+v, want unsupported", version, result)
		}
	}
	if result := parseBun([]byte(`{"lockfileVersion": -0` + body)); !unmodeled(result) {
		t.Errorf("lockfileVersion -0: %+v, want not modeled", result)
	}
}

// bunTopLevelLock is a bun.lock with one root dependency and its package, and members inserted
// where Bun's writer writes them: configVersion after lockfileVersion, and the others between
// workspaces and packages.
func bunTopLevelLock(members string) string {
	if strings.HasPrefix(members, `"configVersion"`) {
		return `{"lockfileVersion": 1, ` + members + `"workspaces": {"": {"dependencies": {"a": "^1.0.0"}}},
		  "packages": {"a": ["a@1.0.0", "", {}, ""]}}`
	}
	return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "^1.0.0"}}}, ` + members + `
	  "packages": {"a": ["a@1.0.0", "", {}, ""]}}`
}

// TestBunTopLevelMembersBunRefuses: Bun's writer writes configVersion as 0 or 1,
// trustedDependencies as an array of strings, an overrides, catalog or catalogs as an object with a
// member, no empty key and values of its types, and each key once, so any other form is not
// modeled, one Bun's reader refuses included (parse_into_binary_lockfile and parse_catalog in
// bun.lock.rs, ConfigVersion::from_expr in ConfigVersion.rs at bun-v1.4.5). The writer's forms are
// read, and a value or override key whose parse the table does not decide is not modeled.
func TestBunTopLevelMembersBunRefuses(t *testing.T) {
	for _, members := range []string{
		`"configVersion": "nope", `, `"configVersion": null, `, `"configVersion": -1, `, `"configVersion": 1.5, `,
		`"configVersion": true, `, `"configVersion": "nope", "configVersion": 1, `,
		`"configVersion": 2, `, `"configVersion": -0, `, `"configVersion": 1.0, `, `"configVersion": 1e3, `,
		`"configVersion": 1, "configVersion": "nope", `, `"overrides": {}, `, `"catalog": {}, `, `"catalogs": {}, `,
		`"trustedDependencies": {}, `, `"trustedDependencies": null, `, `"trustedDependencies": "a", `,
		`"trustedDependencies": [1], `, `"trustedDependencies": ["a", null], `,
		`"overrides": [], `, `"overrides": null, `, `"overrides": "x", `, `"overrides": {"": "1.0.0"}, `,
		`"overrides": {"b": 1}, `, `"overrides": {"b": null}, `, `"overrides": {"b@^1": {"c": 1}}, `,
		`"overrides": {"b": "github:o/r", "": "1.0.0"}, `,
		`"catalog": [], `, `"catalog": null, `, `"catalog": {"": "1.0.0"}, `, `"catalog": {"b": 1}, `,
		`"catalog": {"b": "1.0.0", "b": "2.0.0"}, `, `"catalog": {"b": "1.0.0", "\u0062": "2.0.0"}, `,
		`"catalogs": [], `, `"catalogs": null, `, `"catalogs": {"": {}}, `, `"catalogs": {"g": []}, `,
		`"catalogs": {"g": {"b": 1}}, `, `"catalogs": {"g": {"b": "1.0.0"}, "g": {"b": "2.0.0"}}, `,
	} {
		if result := parseBun([]byte(bunTopLevelLock(members))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", members, briefs(result), result)
		}
	}
	for _, members := range []string{
		`"configVersion": 0, `, `"configVersion": 1, `,
		`"trustedDependencies": [], `, `"trustedDependencies": ["a"], `,
		`"overrides": {"b": "1.0.0", "c": "catalog:", "d": "npm:@s/real@1.0.0", "e": "workspace:*", "f": "npm:^1.0.0", "b@^1": "2.0.0"}, `,
		`"overrides": {"parent@^2": {".": "2.1.0", "child": "1.1.0", "child@^1": "1.2.0", "@s/x@~1": "1.0.0", "y@1.2.3": "^1"}}, `,
		`"catalog": {"b": "^1.0.0", "c": "npm:@s/r@1.0.0"}, "catalogs": {"g": {"b": "^1.0.0"}, "h": {"b": "^2.0.0"}, "default": {"b": "1.0.0"}}, `,
		`"overrides": {"b": "github:o/r"}, "catalog": {"b": "https://example.com/b.tgz"}, "catalogs": {"g": {"b": "git+ssh://example.com/b.git"}}, `,
	} {
		result := parseBun([]byte(bunTopLevelLock(members)))
		clean(t, result)
		if got, want := briefs(result), []string{"a@1.0.0 direct_root/prod remote - -"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", members, got, want)
		}
	}
	for _, members := range []string{
		`"configVersion": 1e400, `,
		`"overrides": {"b": "github:o/%72"}, `, `"overrides": {"b": "npm:x@./y"}, `, `"overrides": {"b": "\u0031.0.0"}, `,
		`"overrides": {"b@latest": {".": "1.0.0"}}, `, `"overrides": {"b@": {".": "1.0.0"}}, `,
		`"overrides": {"b": {"c@v1": "1.0.0"}}, `, `"catalog": {"b": "ftp://example.com/b.tgz"}, `,
		`"catalogs": {"g": {"b": "./a:b"}}, `,
	} {
		if result := parseBun([]byte(bunTopLevelLock(members))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", members, briefs(result), result)
		}
	}
}

// TestBunCatalogNamesPastTheCapAreNotModeled: catalog names are declared names, and a name past
// the cap is not compared with the earlier ones, so a repeat Bun refuses could follow and the file
// is not modeled. At the size cap the names cost a bounded allocation, and an overrides object of
// that size is read without keeping its keys.
func TestBunCatalogNamesPastTheCapAreNotModeled(t *testing.T) {
	var catalog strings.Builder
	for index := range maxRecordsPerFile + 1 {
		catalog.WriteString(`"p` + strconv.Itoa(index) + `": "1.0.0", `)
	}
	members := `"catalog": {` + strings.TrimSuffix(catalog.String(), ", ") + `}, `
	if result := parseBun([]byte(bunTopLevelLock(members))); !unmodeled(result) {
		t.Errorf("a catalog past the name cap: %+v, want not modeled", result)
	}
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks the bound")
	}
	number := strconv.Itoa
	for name, fixture := range map[string]struct {
		prefix, suffix string
		record         func(index int) string
		want           func(parseResult) bool
	}{
		"catalog": {`{"lockfileVersion": 1, "workspaces": {"": {}}, "catalog": {`, `}, "packages": {}}`,
			func(index int) string { return `"p` + number(index) + `":"1"` }, unmodeled},
		"catalogs": {`{"lockfileVersion": 1, "workspaces": {"": {}}, "catalogs": {`, `}, "packages": {}}`,
			func(index int) string { return `"g` + number(index) + `":{"p":"1"}` }, unmodeled},
		"overrides": {`{"lockfileVersion": 1, "workspaces": {"": {}}, "overrides": {`, `}, "packages": {}}`,
			func(index int) string { return `"p` + number(index) + `@^1":{"q":"1"}` },
			func(result parseResult) bool { return !result.Malformed && !result.FormUnmodeled }},
	} {
		data := lockfileAtTheCap(fixture.prefix, ",", fixture.suffix, fixture.record)
		result, allocated := allocatedBy(parseBun, data)
		if !fixture.want(result) || allocated > maxParseAllocation {
			t.Errorf("%s at the size cap: %+v, allocated %d bytes, want at most %d", name, result, allocated,
				maxParseAllocation)
		}
	}
}

// TestBunUnnamedRootEntryIsSkipped: Bun's writer writes the root of a project whose package.json
// has no name as `@root:`, and its reader reads any identifier starting with `@root:` as the root
// (bun.lock.rs at bun-v1.4.5), so such an entry is skipped without a count, as `name@root:` is,
// and one without an object as its second element, which Bun's writer always writes, is not
// modeled.
func TestBunUnnamedRootEntryIsSkipped(t *testing.T) {
	for _, identifier := range []string{"@root:", "@root:x@1.0.0"} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"lodash": "4.17.21"}}},
		  "packages": {"": ["` + identifier + `", {"bin": {"mycli": "./cli.js"}}], "lodash": ["lodash@4.17.21", "", {}, ""]}}`
		result := parseBun([]byte(data))
		clean(t, result)
		if got, want := briefs(result), []string{"lodash@4.17.21 direct_root/prod remote - -"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", identifier, got, want)
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"": ["@root:"], "a": ["a@1.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(data)); !unmodeled(result) {
		t.Errorf("@root: with no object: %+v, want not modeled", result)
	}
}

// TestBunWorkspaceAliasEntries: Bun's reader maps a `workspace:` entry at a key other than a
// member's name to the member whose `workspaces` key is its path, refusing one whose path no
// member has ("Unknown workspace"), and binds the declarations of a member that is not linked
// again from that key (the loop over pkg_rows in bun.lock.rs at bun-v1.4.5). So such an entry for
// a member that is not linked is not modeled, whatever name it gives, one for a linked member is
// read, and one for a path no member has is malformed. From `./<name>` Bun looks a dependency up
// under `./`, so a key there that a member's dependency would bind to is not modeled.
func TestBunWorkspaceAliasEntries(t *testing.T) {
	unlinked := func(alias string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"name": "root", "dependencies": {"pkg1": "1.0.0"}},
		  "packages/pkg1": {"name": "pkg1", "dependencies": {"lodash": "4.17.21"}}},
		  "packages": {"pkg1": ["pkg1@1.0.0", "", {}, ""], "alias-pkg1": ["` + alias + `@workspace:packages/pkg1"],
		  "alias-pkg1/lodash": ["lodash@4.17.21", "", {}, ""], "lodash": ["lodash@4.17.20", "", {}, ""]}}`
	}
	for _, alias := range []string{"pkg1", "other"} {
		if result := parseBun([]byte(unlinked(alias))); !unmodeled(result) {
			t.Errorf("an unlinked member under alias-pkg1 as %s: %q, %+v, want not modeled", alias, briefs(result), result)
		}
	}
	linked := `{"lockfileVersion": 1, "workspaces": {"": {"name": "root", "dependencies": {"alias-lib": "workspace:packages/lib"}},
	  "packages/lib": {"name": "lib", "dependencies": {"foo": "^1.0.0"}}},
	  "packages": {"lib": ["lib@workspace:packages/lib"], "alias-lib": ["lib@workspace:packages/lib"],
	  "foo": ["foo@1.0.0", "", {}, ""]}}`
	result := parseBun([]byte(linked))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0 direct_workspace/prod remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a linked member under alias-lib: %q, want %q", got, want)
	}
	unknown := `{"lockfileVersion": 1, "workspaces": {"": {"name": "root"}},
	  "packages": {"x": ["x@workspace:packages/nope"], "a": ["a@1.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(unknown)); !result.Malformed || len(result.Entries) != 0 {
		t.Errorf("a workspace entry for no member: %q, %+v, want malformed", briefs(result), result)
	}
	dotted := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {"lib": "^2.0.0", "foo": "^2.0.0"}},
	  "packages/lib": {"name": "lib", "dependencies": {"foo": "^1.0.0"}}},
	  "packages": {"lib": ["lib@2.0.0", "", {}, ""], "./lib": ["lib@workspace:packages/lib"],
	  "./foo": ["foo@1.0.0", "", {}, ""], "foo": ["foo@2.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(dotted)); !unmodeled(result) {
		t.Errorf("an unlinked member's dependency under ./: %q, %+v, want not modeled", briefs(result), result)
	}
}

// TestParseNPMLinkOutsideNodeModulesIsUnmodeled: npm writes a link entry only under node_modules,
// and arborist loads the project entry as the project whatever its link flag and any other entry
// with one as a link at its key, so a file with a link entry outside node_modules, the project
// entry included, is not modeled, rather than hiding the link's target or reading the project as
// a link.
func TestParseNPMLinkOutsideNodeModulesIsUnmodeled(t *testing.T) {
	foo := `"node_modules/foo": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "integrity": "` + integrityA + `"}`
	for name, packages := range map[string]string{
		"a link keyed outside node_modules": `"": {"dependencies": {"foo": "^1.0.0"}}, "ghost": {"link": true, "resolved": "node_modules/foo"}, ` + foo,
		"a project entry with a link flag":  `"": {"link": true, "dependencies": {"foo": "^1.0.0"}}, ` + foo,
		"a member with a link flag": `"": {"workspaces": ["packages/*"]}, "packages/a": {"link": true, "resolved": "x"}, ` +
			`"node_modules/a": {"resolved": "packages/a", "link": true}, ` + foo,
	} {
		for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
			if result := parse([]byte(`{"lockfileVersion": 3, "packages": {` + packages + `}}`)); !unmodeled(result) {
				t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
			}
		}
	}
	result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"foo": "^1.0.0"}}, ` + foo + `}}`))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0 direct_root/prod remote registry.npmjs.org ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("without a link: %q, want %q", got, want)
	}
}

// TestParseNPMLinkToAFetchedPackage: arborist links a `file:` dependency to the package already at
// the path it names, such as a registry package's `file:../foo` beside it, so a link whose target
// is in the project under node_modules adds no row, and the
// target is listed by its own key, with its own name, location, patch record and relationship,
// and a declaration through the link makes it direct. A linked directory with no record of a
// fetch is a local package, and a link to an entry whose version is not a string, which npm
// copies from the installed package.json, is counted once and lists nothing.
func TestParseNPMLinkToAFetchedPackage(t *testing.T) {
	foo := `"node_modules/foo": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "integrity": "` + integrityA + `"`
	data := `{"lockfileVersion": 4, "packages": {"": {"dependencies": {"foo": "^1.0.0", "bar": "^1.0.0"}},
	  "node_modules/bar": {"version": "1.0.0", "dependencies": {"a": "file:../foo"}},
	  "node_modules/bar/node_modules/a": {"link": true, "resolved": "node_modules/foo"},
	  ` + foo + `, "patched": {"path": "patches/foo.patch", "integrity": "` + integrityB + `"}}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"bar@1.0.0 direct_root/prod - - -", "foo@1.0.0 direct_root/prod remote registry.npmjs.org ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if got := patchedColumn(result); !reflect.DeepEqual(got, []string{"0", ""}) {
		t.Errorf("patched = %q, want 0 and NULL", got)
	}
	declared := `{"lockfileVersion": 3, "packages": {"": {"devDependencies": {"a": "file:node_modules/foo"}},
	  "node_modules/a": {"link": true, "resolved": "node_modules/foo"}, ` + foo + `}}}`
	result = parseNPM([]byte(declared))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0 direct_root/prod remote registry.npmjs.org ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("declared through the link: %q, want %q", got, want)
	}
	folder := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:vendor/node_modules/x"}},
	  "node_modules/a": {"link": true, "resolved": "vendor/node_modules/x"}, "vendor/node_modules/x": {"name": "x", "version": "1.0.0"}}}`
	result = parseNPM([]byte(folder))
	clean(t, result)
	if got, want := briefs(result), []string{"x@1.0.0 direct_root/prod local - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a linked directory: %q, want %q", got, want)
	}
	dropped := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:node_modules/foo"}},
	  "node_modules/a": {"link": true, "resolved": "node_modules/foo"}, "node_modules/foo": {"version": 1}}}`
	if result := parseNPM([]byte(dropped)); result.FormUnmodeled || result.Dropped != 1 || len(result.Entries) != 0 {
		t.Errorf("a link to an entry with a numeric version: %+v, want one dropped and no rows", result)
	}
}

// TestParseNPMLockfileVersionForms: arborist compares lockfileVersion with 4 and reads the file
// whatever else it is, so a version that is neither a number nor null is not modeled rather than
// malformed, an integer too long for 64 bits is unsupported, as any other version outside 1 to 4
// is, whichever its sign, and a hidden lockfile with no version or a null one, which arborist
// reads, is not modeled. A top level that is not an object is not modeled, apart from null, which
// arborist fails to load.
func TestParseNPMLockfileVersionForms(t *testing.T) {
	body := `, "packages": {"node_modules/a": {"version": "1.0.0"}}}`
	for _, version := range []string{`"3"`, `false`, `true`, `""`, `[]`, `{}`} {
		for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
			if result := parse([]byte(`{"lockfileVersion": ` + version + body)); !unmodeled(result) {
				t.Errorf("version %s: %+v, want not modeled", version, result)
			}
		}
	}
	for _, version := range []string{"99999999999999999999", "-99999999999999999999", "9223372036854775808", "5", "-1"} {
		for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
			if result := parse([]byte(`{"lockfileVersion": ` + version + body)); !result.Unsupported || result.Malformed || len(result.Entries) != 0 {
				t.Errorf("version %s: %+v, want unsupported", version, result)
			}
		}
	}
	for _, data := range []string{`{"packages": {"node_modules/a": {"version": "1.0.0"}}}`, `{"lockfileVersion": null` + body} {
		if result := parseNPMHidden([]byte(data)); !unmodeled(result) {
			t.Errorf("hidden %s: %+v, want not modeled", data, result)
		}
	}
	for _, data := range []string{`[]`, `"x"`, `1`, `true`, ` [ ] `} {
		for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
			if result := parse([]byte(data)); !unmodeled(result) {
				t.Errorf("top level %s: %+v, want not modeled", data, result)
			}
		}
	}
	for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
		if result := parse([]byte(" null\n")); !result.Malformed {
			t.Errorf("top level null: %+v, want malformed", result)
		}
	}
	result := parseNPM([]byte(`{"lockfileVersion": 3` + body))
	clean(t, result)
	if len(result.Entries) != 1 || result.Entries[0].LockfileVersion != "3" {
		t.Errorf("version 3: %+v, want one row at version 3", result)
	}
}

// TestParseNPMMergeConflictIsUnmodeled: arborist reads a lockfile with parse-conflict-json, which
// reads a file with seven `<`, seven `=` and seven `>` in a row anywhere as a git merge conflict
// and merges its two sides, so such a file, the conflicted lockfile git leaves and one whose
// strings have the runs, is not modeled, rather than malformed or read as one JSON document.
func TestParseNPMMergeConflictIsUnmodeled(t *testing.T) {
	conflicted := `{
  "lockfileVersion": 3,
  "packages": {
<<<<<<< HEAD
    "node_modules/a": {"version": "1.0.0"}
=======
    "node_modules/a": {"version": "1.1.0"}
>>>>>>> branch
  }
}
`
	inStrings := `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": "https://x.example.com/<<<<<<<=======>>>>>>>.tgz"}}}`
	for name, data := range map[string]string{"conflicted": conflicted, "in strings": inStrings} {
		for _, parse := range []func([]byte) parseResult{parseNPM, parseNPMHidden} {
			if result := parse([]byte(data)); !unmodeled(result) {
				t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
			}
		}
	}
	partial := `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": "https://x.example.com/<<<<<<<=======.tgz"}}}`
	if result := parseNPM([]byte(partial)); result.FormUnmodeled || result.Malformed || len(result.Entries) != 1 {
		t.Errorf("two of the three runs: %+v, want the row", result)
	}
}

// TestParsePnpmNumericLockfileVersionIsUnmodeled: js-yaml reads a plain lockfileVersion outside the
// grammar that starts like a number, such as `9e0`, as that number, and pnpm takes the number's
// text as the version, so `9e0` is 9.0 to pnpm, and such a file is not modeled at the version's
// line rather than malformed. A quoted one, which pnpm reads as text that is no version, and one
// that is not a number stay malformed.
func TestParsePnpmNumericLockfileVersionIsUnmodeled(t *testing.T) {
	body := "\npackages:\n\n  left@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, version := range []string{"9e0", "6e0", "5.4e0", "0x9", "+9.0", ".9e1"} {
		result := parsePnpm([]byte("lockfileVersion: " + version + "\n" + body))
		if !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", version, result)
		}
	}
	setup := "---\nlockfileVersion: 9e0\n\nimporters:\n\n  .:\n    configDependencies: {}\n---\nlockfileVersion: '9.0'\n" + body
	if result := parsePnpm([]byte(setup)); !unmodeled(result) || result.ErrorLine != 2 {
		t.Errorf("the setup document's version: %+v, want not modeled at line 2", result)
	}
	for _, version := range []string{"'9e0'", "abc", "true"} {
		if result := parsePnpm([]byte("lockfileVersion: " + version + "\n" + body)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", version, result)
		}
	}
	result := parsePnpm([]byte("lockfileVersion: '9.0'\n" + body))
	clean(t, result)
	if got, want := briefs(result), []string{"left@1.0.0 -/- remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("9.0: %q, want %q", got, want)
	}
}

// TestBunVersionParsesSources: Bun parses each workspace dependency range with dependency::parse
// and refuses the file for one it does not take, so a range is read only where its parse is
// certain: a range, a dist-tag, a path with no `:`, a protocol Bun reads whole, a git, tarball or
// GitHub URL, a GitHub shorthand Bun takes apart and `user@host:path`. A folder or tarball path
// with another protocol, an `npm:` alias of a path, a catalog or a URL, a URL scheme Bun refuses
// as a tarball, and a GitHub source with an escape Bun decodes are not decided.
func TestBunVersionParsesSources(t *testing.T) {
	for _, text := range []string{"^1.0.0", "latest", "", "1.x || 2", "./local", "../x/y", "/abs/p", "~/p.tgz", "~1.2.3",
		"file:../x", "link:x", "workspace:*", "catalog:", "npm:x@^1", "npm:@s/x@1.0.0",
		"git+ssh://git@github.com/o/r.git#abc", "git+file:///x", "ssh://git@host/r.git",
		"https://example.com/x.tgz", "http://example.com/x", "https://github.com/o/r/archive/v1.tar.gz",
		"https://github.com/o/r/tarball/main", "https://github.com/o/r/tree/main", "https://www.github.com/o/r",
		"https://github.com/o/r", "https://github.com/o/r.git#v1.0.0", "git+https://github.com/o/r.git#semver:^1.0.0",
		"git://github.com/o/r.git", "git+https://gitlab.com/o/r.git", "git+http://example.com/r",
		"github:o/r", "github:o/r#feature/x", "o/r", "o/r#v1", "1o/r", "git@github.com:o/r.git", "git@host:path.tar"} {
		if !bunVersionParses([]byte(`"` + text + `"`)) {
			t.Errorf("%q: not decided, want parsed", text)
		}
	}
	for _, text := range []string{"./a:b", "npm:b@./bad", "npm:b@catalog:", "npm:b@https://example.com/a.tgz",
		"npm:b@github:o/r", "ftp://example.com/x.tgz", "a/b/c", "github:o/%72", "https://github.com/o/.git",
		"https://github.com/o/..", "github:o/r#100%", "o/r with space", "C:/x", "x\\u002fy", " ./x:y"} {
		if bunVersionParses([]byte(`"` + text + `"`)) {
			t.Errorf("%q: parsed, want not decided", text)
		}
	}
}

// TestBunWorkspaceRangeBunRefuses: a workspace dependency range Bun's dependency::parse refuses,
// such as `npm:b@./bad`, makes Bun refuse the file, and a range whose parse is not decided, an
// unresolved optional's included, leaves the file not modeled, rather than listing its packages
// complete. Sources Bun writes there are read.
func TestBunWorkspaceRangeBunRefuses(t *testing.T) {
	for _, workspaces := range []string{
		`"": {"dependencies": {"a": "npm:b@./bad"}}`,
		`"": {"dependencies": {"a": "^1.0.0"}, "optionalDependencies": {"c": "./x:y"}, "unresolved": ["c"]}`,
		`"": {}, "packages/m": {"name": "m", "devDependencies": {"a": "ftp://example.com/a.tgz"}}`,
	} {
		data := `{"lockfileVersion": 1, "workspaces": {` + workspaces + `}, "packages": {"a": ["b@1.0.0", "", {}, ""], "m": ["m@workspace:packages/m"]}}`
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", workspaces, briefs(result), result)
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "github:o/r#v1", "b": "git+https://github.com/o/b.git", "c": "https://example.com/c.tgz", "d": "../d"}}},
	  "packages": {"a": ["a@github:o/r#abc", {}, "abc"], "b": ["b@1.0.0", "", {}, ""], "c": ["c@https://example.com/c.tgz", {}], "d": ["d@file:../d", {}]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"b@1.0.0 direct_root/prod remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("sources Bun writes: %q, want %q", got, want)
	}
}

// TestBunPackageMetadataBunRefuses: Bun's reader reads the dependencies of each `packages` entry
// from its metadata object, and refuses the file for a range that dependency::parse refuses and a
// dependency name that does not fit macOS's path buffer joined to the key, so such an entry is
// counted, as is one whose range's parse is not decided. Bun's writer writes each group as an object
// of strings, optionalPeers and unresolved as arrays of strings, each field once, in its order and
// with its exact name, and the root's entry with no dependencies, so any other metadata is not
// modeled.
func TestBunPackageMetadataBunRefuses(t *testing.T) {
	lock := func(entry string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"b": "^1.0.0"}}}, "packages": {"b": ` + entry + `}}`
	}
	long := func(length int) string { return strings.Repeat("n", length) }
	for _, entry := range []string{
		`["b@1.0.0", "", {"optionalDependencies": {"c": "^1.0.0", "d": "github:o/r", "e": "https://example.com/e.tgz"}, "peerDependencies": {"c": "*"}, "optionalPeers": ["c"], "bin": {"x": "y"}}, ""]`,
		`["b@1.0.0", "", {"optionalDependencies": {"` + long(1022) + `": "1.0.0"}}, ""]`,
		`["b@https://example.com/b.tgz", {"optionalDependencies": {"c": "file:../c"}}]`, `["b@root:", {}]`,
	} {
		result := parseBun([]byte(lock(entry)))
		clean(t, result)
		if result.Dropped != 0 {
			t.Errorf("%.100s: %+v, want read", entry, result)
		}
	}
	for _, info := range []string{`{"peerDependencies": {"c": "npm:x@./y"}}`,
		`{"dependencies": {"c": "ftp://example.com/c.tgz"}}`, `{"dependencies": {"` + long(1023) + `": "1.0.0"}}`} {
		for _, entry := range []string{`["b@1.0.0", "", ` + info + `, ""]`, `["b@github:o/r#abc", ` + info + `, "o-r-abc"]`,
			`["b@https://example.com/b.tgz", ` + info + `]`} {
			result := parseBun([]byte(lock(entry)))
			if result.Dropped != 1 || len(result.Entries) != 0 || unmodeled(result) || result.Malformed {
				t.Errorf("%.100s: %q, %+v, want one counted", entry, briefs(result), result)
			}
		}
	}
	for _, info := range []string{`{"dependencies": []}`, `{"dependencies": null}`, `{"dependencies": {}}`,
		`{"devDependencies": {"c": 1}}`, `{"optionalPeers": "c"}`, `{"unresolved": [1]}`,
		`{"dependencies": 5, "dependencies": {}}`, `{"dependencie\u0073": 5}`, `{"Dependencies": {"c": "1.0.0"}}`,
		`{"optionalPeers": ["c"], "peerDependencies": {"c": "*"}}`,
		`{"optionalDependencies": {"c": "^1.0.0"}, "optionalDependencies": {"c": "^1.0.0"}}`} {
		for _, entry := range []string{`["b@1.0.0", "", ` + info + `, ""]`, `["b@github:o/r#abc", ` + info + `, "o-r-abc"]`,
			`["b@https://example.com/b.tgz", ` + info + `]`, `["b@root:", ` + info + `]`} {
			if result := parseBun([]byte(lock(entry))); !unmodeled(result) || result.ErrorLine != 1 {
				t.Errorf("%.100s: %q, %+v, want not modeled at line 1", entry, briefs(result), result)
			}
		}
	}
}

// TestBunUnboundRequiredDependencyBunRefuses: Bun's reader refuses the file for a production or
// development dependency of the root, or of a linked member, that binds to no `packages` key and
// no member of its name, and leaves an optional one unbound. A member that is not linked has its
// dependencies bound from its `packages` rows, so it refuses nothing here, and the check is skipped
// when the record cap cut `packages` or a member's name repeats.
func TestBunUnboundRequiredDependencyBunRefuses(t *testing.T) {
	entry := func(name string) string { return `"` + name + `": ["` + name + `@1.0.0", "", {}, ""]` }
	lock := func(version, workspaces, packages string) string {
		return `{"lockfileVersion": ` + version + `, "workspaces": {` + workspaces + `}, "packages": {` + packages + `}}`
	}
	for name, data := range map[string]string{
		"a root dependency":           lock("1", `"": {"dependencies": {"a": "^1.0.0"}}`, entry("b")),
		"a root dev dependency":       lock("1", `"": {"devDependencies": {"a": "^1.0.0"}}`, ""),
		"version 0":                   lock("0", `"": {"dependencies": {"a": "^1.0.0"}}`, ""),
		"a linked member's":           lock("2", `"": {}, "packages/m": {"name": "m", "dependencies": {"x": "^1.0.0"}}`, entry("a")),
		"a member's nested elsewhere": lock("2", `"": {}, "packages/m": {"name": "m", "dependencies": {"x": "^1.0.0"}}, "packages/n": {"name": "n"}`, `"n/x": ["x@1.0.0", "", {}, ""]`),
	} {
		if result := parseBun([]byte(data)); !result.Malformed {
			t.Errorf("%s: %q, %+v, want malformed", name, briefs(result), result)
		}
	}
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"an optional dependency": {lock("1", `"": {"optionalDependencies": {"a": "^1.0.0"}}`, entry("b")),
			[]string{"b@1.0.0 indirect/- remote - -"}},
		"a member of the name": {lock("1", `"": {"dependencies": {"lib": "workspace:*"}}, "packages/lib": {"name": "lib"}`, entry("b")),
			[]string{"b@1.0.0 indirect/- remote - -"}},
		"a linked member's at the top level": {lock("1", `"": {}, "packages/m": {"name": "m", "dependencies": {"a": "^1.0.0", "lib": "^1.0.0"}}, "packages/lib": {"name": "lib"}`,
			entry("a")), []string{"a@1.0.0 direct_workspace/prod remote - -"}},
		"a linked member's nested": {lock("1", `"": {}, "packages/m": {"name": "m", "devDependencies": {"a": "^1.0.0"}}`, `"m/a": ["a@1.0.0", "", {}, ""]`),
			[]string{"a@1.0.0 direct_workspace/dev remote - -"}},
		"a member that is not linked": {lock("2", `"": {"dependencies": {"m": "^1.0.0"}}, "packages/m": {"name": "m", "dependencies": {"x": "^1.0.0"}}`,
			entry("m")), []string{"m@1.0.0 direct_root/prod remote - -"}},
	} {
		result := parseBun([]byte(testCase.data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: %q, want %q", name, got, testCase.want)
		}
	}
	repeated := lock("1", `"": {}, "packages/m": {"name": "m", "dependencies": {"x": "^1.0.0"}}, "packages/n": {"name": "m"}`, "")
	if result := parseBun([]byte(repeated)); result.Malformed || !unmodeled(result) {
		t.Errorf("a repeated member name: %+v, want not modeled", result)
	}
	var many strings.Builder
	for index := range maxRecordsPerFile + 1 {
		if index > 0 {
			many.WriteString(", ")
		}
		many.WriteString(entry("p" + strconv.Itoa(index)))
	}
	capped := parseBun([]byte(lock("1", `"": {"dependencies": {"absent": "^1.0.0"}}`, many.String())))
	if capped.Malformed || !capped.Truncated {
		t.Errorf("past the record cap: malformed %v, truncated %v, want truncated", capped.Malformed, capped.Truncated)
	}
}

// TestBunCommentsAreNotModeled: Bun's writer writes no comment, so a bun.lock with one is not
// modeled, at the comment's line, and Bun's JSON lexer ends a `//` comment at a carriage return,
// U+2028 or U+2029 and reads the rest of its line, so one with such a break is not modeled either.
func TestBunCommentsAreNotModeled(t *testing.T) {
	lock := func(lineBreak string) string {
		return "{\"lockfileVersion\": 1, \"workspaces\": {\"\": {}}, \"packages\": {\n  // note" + lineBreak +
			"\"hidden\": [\"hidden@1.0.0\", \"\", {}, \"\"],\n  \"good\": [\"good@1.0.0\", \"\", {}, \"\"]\n}}"
	}
	for name, lineBreak := range map[string]string{"a carriage return": "\r", "U+2028": "\u2028", "U+2029": "\u2029"} {
		if result := parseBun([]byte(lock(lineBreak))); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	for name, lineBreak := range map[string]string{"a line feed": "\n", "a carriage return and a line feed": "\r\n"} {
		if result := parseBun([]byte(lock(lineBreak))); !unmodeled(result) || result.ErrorLine != 2 {
			t.Errorf("%s: %q, %+v, want not modeled at line 2", name, briefs(result), result)
		}
	}
	block := "{\"lockfileVersion\": 1, /* note */ \"workspaces\": {\"\": {}}, \"packages\": {}}"
	if result := parseBun([]byte(block)); !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("a block comment: %+v, want not modeled at line 1", result)
	}
}

// TestBunEmptyElementCommaBunRefuses: Bun's parser takes a comma only after a value, so a bun.lock
// whose object or array has a comma right after its opening bracket is malformed, while a trailing
// comma after a value is read.
func TestBunEmptyElementCommaBunRefuses(t *testing.T) {
	for name, data := range map[string]string{
		"an object":                  `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {,}}`,
		"an object with a comment":   `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": { /* c */ , }}`,
		"an array":                   `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}, "trustedDependencies": [,]}`,
		"a workspace's dependencies": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {,}}}}`,
	} {
		if result := parseBun([]byte(data)); !result.Malformed {
			t.Errorf("%s: %q, %+v, want malformed", name, briefs(result), result)
		}
	}
	result := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {},}, "packages": {"a": ["a@1.0.0", "", {}, ""],},}`))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 indirect/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("trailing commas: %q, want %q", got, want)
	}
}

// TestNPMLinkToALinkNotModeled: npm writes a link's target as the real path of the directory it
// links to, never another link, and arborist binds a link to a link only when the target comes
// first in the file, so a lockfile with a link whose target is a link entry is not modeled, in
// either order.
func TestNPMLinkToALinkNotModeled(t *testing.T) {
	target := `"vendor/c": {"name": "c", "version": "1.0.0"}`
	first := `"node_modules/b": {"link": true, "resolved": "vendor/c"}`
	second := `"node_modules/a": {"link": true, "resolved": "node_modules/b"}`
	for name, entries := range map[string]string{
		"the target link first": target + ", " + first + ", " + second,
		"the target link last":  target + ", " + second + ", " + first,
		"a link to itself":      `"node_modules/a": {"link": true, "resolved": "node_modules/a"}`,
	} {
		data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:vendor/c"}}, ` + entries + `}}`
		if result := parseNPM([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"b": "file:vendor/c"}}, ` + target + ", " + first + `}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"c@1.0.0 direct_root/prod local - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a link to a directory: %q, want %q", got, want)
	}
}

// TestBunRepeatedKeyBeforeABindingNotModeled: Bun's writer writes each `packages` key once, so a
// repeated key makes the file not modeled, before or after a root dependency's key, which is then
// never taken for unbound.
func TestBunRepeatedKeyBeforeABindingNotModeled(t *testing.T) {
	for name, packages := range map[string]string{
		"the key after the repeat":  `"w": ["w@workspace:w"], "w": ["w@workspace:w"], "a": ["a@1.0.0", "", {}, ""]`,
		"the key before the repeat": `"a": ["a@1.0.0", "", {}, ""], "w": ["w@workspace:w"], "w": ["w@workspace:w"]`,
	} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1.0.0"}}, "w": {"name": "w"}}, "packages": {` +
			packages + `}}`
		if result := parseBun([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
}

// TestBunAliasNameWithSchemeNotDecided: Bun infers an `npm:` alias's tag from the part after the
// name's `@` and parses the whole text with it, refusing a tarball whose text has `://`, so an
// alias whose name has `://` is not decided, and a workspace range with one leaves the file not
// modeled.
func TestBunAliasNameWithSchemeNotDecided(t *testing.T) {
	for _, text := range []string{"npm:x://y@foo.tgz", "npm:@s://y@1.0.0", "npm:x://y@^1"} {
		if bunVersionParses([]byte(`"` + text + `"`)) {
			t.Errorf("%q: parsed, want not decided", text)
		}
	}
	for _, text := range []string{"npm:x@foo.tgz", "npm:x:y@1.0.0", "npm:x://y"} {
		if !bunVersionParses([]byte(`"` + text + `"`)) {
			t.Errorf("%q: not decided, want parsed", text)
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "npm:x://y@foo.tgz"}}}, ` +
		`"packages": {"a": ["a@1.0.0", "", {}, ""]}}`
	if result := parseBun([]byte(data)); !unmodeled(result) {
		t.Errorf("a workspace range: %q, %+v, want not modeled", briefs(result), result)
	}
}

// TestBunSourceEntryBunRefusesCounted: a `packages` entry with a source Bun's reader refuses, or
// reads as another kind than the table takes it for, is counted, and the forms Bun's writer gives
// a source, or Bun reads as the table does, are still left out cleanly.
func TestBunSourceEntryBunRefusesCounted(t *testing.T) {
	for name, entry := range map[string]string{
		"a GitHub repository URL":            `1, ["a@https://github.com/owner/repo", {}]`,
		"a GitHub repository URL with a tag": `1, ["a@https://github.com/owner/repo", {}, "abc123"]`,
		"a GitHub tree URL":                  `1, ["a@https://github.com/owner/repo/tree/main", {}]`,
		"a GitLab repository URL":            `1, ["a@https://www.gitlab.com/owner/repo", {}]`,
		"a git+ prefix with no git scheme":   `1, ["a@git+foo", {}, "abc123"]`,
		"a github: prefix with no shorthand": `1, ["a@github:owner", {}, "abc123"]`,
		"a name Bun does not install":        `1, ["../bad@file:./a", {}]`,
		"a name with a colon":                `1, ["a:b@file:./a", {}]`,
		"a tarball Bun reads as a range":     `1, ["a@x.tgz", {}]`,
		"a tarball's bad integrity":          `2, ["a@https://example.com/a.tgz", {}, "sha512-bad"]`,
		"a GitHub entry's bad integrity":     `2, ["a@github:owner/repo", {}, "owner-repo-1234", "sha512-bad"]`,
		"a git entry's bad integrity":        `3, ["a@git+https://example.com/a.git#abc", {}, "abc", "md5-AAAA"]`,
	} {
		version, row, _ := strings.Cut(entry, ", ")
		data := `{"lockfileVersion": ` + version + `, "workspaces": {"": {}}, "packages": {"a": ` + row + `}}`
		if result := parseBun([]byte(data)); result.Dropped != 1 || result.Malformed || result.FormUnmodeled ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %q, %+v, want the entry counted", name, briefs(result), result)
		}
	}
	for name, entry := range map[string]string{
		"a remote tarball":                     `1, ["a@https://example.com/a.tgz", {}]`,
		"a GitHub tarball path":                `1, ["a@https://github.com/owner/repo/tarball/v1", {}]`,
		"a GitHub archive URL":                 `1, ["a@https://github.com/owner/repo/archive/v1.zip", {}]`,
		"a GitLab archive URL":                 `1, ["a@https://gitlab.com/owner/repo/-/archive/v1/repo-v1.zip", {}]`,
		"a Bitbucket download URL":             `1, ["a@https://bitbucket.org/owner/repo/get/v1.zip", {}]`,
		"a sourcehut archive URL":              `1, ["a@https://git.sr.ht/~owner/repo/archive/v1.tar.gz", {}]`,
		"a git entry":                          `1, ["a@git+https://github.com/owner/repo#abc", {}, "owner-repo-abc"]`,
		"an ssh git entry":                     `1, ["a@git+ssh://git@example.com/a.git#abc", {}, "abc"]`,
		"a GitHub entry":                       `1, ["a@github:owner/repo#abc", {}, "owner-repo-abc"]`,
		"a folder":                             `1, ["a@file:./a", {}]`,
		"a symlink":                            `1, ["a@link:a", {}]`,
		"a local tarball":                      `1, ["a@../a.tgz", {}]`,
		"a local tarball after a drive":        `1, ["a@C:/a/a.tgz", {}]`,
		"a local tarball in the home folder":   `1, ["a@~/a.tgz", {}]`,
		"a bad integrity before version 2":     `1, ["a@https://example.com/a.tgz", {}, "sha512-bad"]`,
		"an empty integrity":                   `2, ["a@https://example.com/a.tgz", {}, ""]`,
		"a GitHub entry's empty integrity":     `2, ["a@github:owner/repo", {}, "owner-repo-1234", ""]`,
		"a tarball's integrity":                `2, ["a@https://example.com/a.tgz", {}, "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="]`,
		"a scoped name":                        `1, ["@s/a@file:./a", {}]`,
		"a name in another script":             "1, [\"\u00e9@file:./a\", {}]",
		"a GitHub entry's integrity version 3": `3, ["a@github:owner/repo", {}, "owner-repo-1234", "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="]`,
	} {
		version, row, _ := strings.Cut(entry, ", ")
		data := `{"lockfileVersion": ` + version + `, "workspaces": {"": {}}, "packages": {"a": ` + row + `}}`
		result := parseBun([]byte(data))
		if len(result.Entries) != 0 {
			t.Errorf("%s: %q, want nothing listed", name, briefs(result))
		}
		if result.Malformed || result.Unsupported || result.Dropped != 0 || result.FormUnmodeled || result.Undecided {
			t.Errorf("%s: %+v, want a clean parse", name, result)
		}
	}
}

// TestPnpmPlainVersionPnpmReadsAsANumberNotModeled: js-yaml reads a plain lockfileVersion as a
// number, and pnpm takes the number's text, so `9.00`, `09` and `9` are 9.0 to pnpm, `5.40` is 5.4
// and `5.0` is 5, and pnpm 8 reads a plain `6.0`, the number 6, with the layout before 6.0. pnpm
// writes only 5 to 5.4 plain, so any other plain version with a major this table reads is not
// modeled, and the quoted forms pnpm writes are still read.
func TestPnpmPlainVersionPnpmReadsAsANumberNotModeled(t *testing.T) {
	body := "\npackages:\n\n  /left/1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, version := range []string{"6.0", "9.0", "9.00", "09", "9", "6.00", "6", "5.40", "5.0", "5.5", "005"} {
		result := parsePnpm([]byte("lockfileVersion: " + version + "\n" + body))
		if !unmodeled(result) || result.ErrorLine != 1 {
			t.Errorf("%s: %+v, want not modeled at line 1", version, result)
		}
	}
	for _, version := range []string{"5", "5.1", "5.2", "5.3", "5.4"} {
		result := parsePnpm([]byte("lockfileVersion: " + version + "\n" + body))
		clean(t, result)
		if len(result.Entries) != 1 {
			t.Errorf("%s: %q, want the row", version, briefs(result))
		}
	}
	v6 := "lockfileVersion: '6.0'\n\npackages:\n\n  /left@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	if result := parsePnpm([]byte(v6)); len(result.Entries) != 1 || result.FormUnmodeled || result.Unsupported {
		t.Errorf("a quoted 6.0: %q, %+v, want the row", briefs(result), result)
	}
}

// TestNPMWorkspaceDollarBraceIsText: brace-expansion keeps a group right after a `$` as text, with
// every group inside it, and expands the groups around it, so a local dependency at one of the
// paths such a group would give is listed, not skipped as a member.
func TestNPMWorkspaceDollarBraceIsText(t *testing.T) {
	for patterns, members := range map[string]map[string]bool{
		`["packages/${a,b}"]`: {"packages/${a,b}": true, "packages/$a": false, "packages/$b": false},
		`["${a,{b,c}}"]`:      {"${a,{b,c}}": true, "$a": false, "${a,b}": false},
		`["${a}/{b,c}"]`:      {"${a}/b": true, "${a}/c": true, "${a}/{b,c}": false},
		`["${a,b}{c,d}"]`:     {"${a,b}c": true, "${a,b}d": true, "$ac": false},
		`["{x,${a,b}}"]`:      {"x": true, "${a,b}": true, "$a": false},
		`["${a{b,c}"]`:        {"${ab": true, "${ac": true},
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
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"workspaces": ["packages/${a,b}"]},
	  "node_modules/a": {"resolved": "packages/$a", "link": true}, "packages/$a": {"name": "a", "version": "1.0.0"}}}`
	if got := briefs(parseNPM([]byte(data))); !reflect.DeepEqual(got, []string{"a@1.0.0 indirect/prod local - -"}) {
		t.Errorf("entries = %q, want the local package listed", got)
	}
}

// TestYarnBerryRepeatedResolutionNotModeled: Berry keeps one package per locator, from the last
// entry that resolves to it, and its writer gives each locator one entry, so two entries with one
// resolution, a workspace's or a package's, are not modeled rather than read as their union.
func TestYarnBerryRepeatedResolutionNotModeled(t *testing.T) {
	head := "__metadata:\n  version: 8\n\n"
	root := func(header, dependency string) string {
		return "\"" + header + "\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  dependencies:\n" +
			"    foo: \"" + dependency + "\"\n  linkType: soft\n\n"
	}
	foo := func(version string) string {
		return "\"foo@npm:^" + version + "\":\n  version: " + version + "\n  resolution: \"foo@npm:" + version +
			"\"\n  linkType: hard\n\n"
	}
	for name, data := range map[string]string{
		"a workspace": head + root("app@workspace:.", "npm:^1.0.0") + root("app@workspace:./", "npm:^2.0.0") +
			foo("1.0.0") + foo("2.0.0"),
		"a package": head + root("app@workspace:.", "npm:^1.0.0") + foo("1.0.0") +
			"\"foo@npm:~1.0.0\":\n  version: 1.0.1\n  resolution: \"foo@npm:1.0.0\"\n  linkType: hard\n",
	} {
		if result := parseYarn([]byte(data)); !unmodeled(result) {
			t.Errorf("%s: %q, %+v, want not modeled", name, briefs(result), result)
		}
	}
	data := head + "\"app@workspace:., app@workspace:./\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    foo: \"npm:^2.0.0\"\n  linkType: soft\n\n" + foo("1.0.0") + foo("2.0.0")
	result := parseYarn([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0 indirect/- remote - -", "foo@2.0.0 direct_root/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("one entry: %q, want %q", got, want)
	}
}

// TestBunRowDependencyBoundOrRefused: Bun's reader binds each required dependency of every
// `packages` entry but the root's and a linked member's from the entry's key, then under each
// package above it, a scoped package's two segments taken as one, then at the top level, a
// member's name included, and refuses the file for one that binds to nothing. A `catalog:` range
// of a package, an optional dependency and a peer may stay unbound. A member that is not linked
// has its required dependencies bound from its `./<name>` entry. Bun's reader also refuses the file
// when the walk from a key meets an `@` inside a segment or a scope with no name after it, for a
// dependency of any group, an optional one and a peer included, and its writer emits no such key,
// so a file with one is not modeled.
func TestBunRowDependencyBoundOrRefused(t *testing.T) {
	lock := func(workspaces, packages string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1.0.0"}}` + workspaces +
			`}, "packages": {"a": ["a@1.0.0", "", {}, ""]` + packages + `}}`
	}
	row := func(key, name, info string) string {
		return `, "` + key + `": ["` + name + `@1.0.0", "", ` + info + `, ""]`
	}
	unlinked := `, "packages/app": {"name": "app", "dependencies": {"left": "1.0.0"}}`
	for name, data := range map[string]string{
		"a package's dependency": lock("", row("b", "b", `{"dependencies": {"missing": "1.0.0"}}`)),
		"a dev dependency":       lock("", row("b", "b", `{"devDependencies": {"missing": "1.0.0"}}`)),
		"a source's dependency":  lock("", `, "b": ["b@file:./b", {"dependencies": {"missing": "1.0.0"}}]`),
		"a nested dependency":    lock("", row("a/b", "b", `{"dependencies": {"c": "1.0.0"}}`)+row("x/c", "c", `{}`)),
		"an unlinked member's dependency": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"app": "1.0.0"}}` +
			unlinked + `}, "packages": {"app": ["app@1.0.0", "", {}, ""], "./app": ["app@workspace:packages/app"]}}`,
	} {
		if result := parseBun([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %q, %+v, want malformed", name, briefs(result), result)
		}
	}
	for name, data := range map[string]string{
		"its own copy":           lock("", row("b", "b", `{"dependencies": {"c": "1.0.0"}}`)+row("b/c", "c", `{}`)),
		"the top level":          lock("", row("b", "b", `{"dependencies": {"a": "1.0.0"}}`)),
		"a copy above":           lock("", row("b", "b", `{}`)+row("b/c", "c", `{"dependencies": {"d": "1.0.0"}}`)+row("b/d", "d", `{}`)),
		"a scoped package":       lock("", row("p", "p", `{}`)+row("p/@s/q", "@s/q", `{"dependencies": {"x": "1.0.0"}}`)+row("p/x", "x", `{}`)),
		"a member's name":        lock(`, "packages/lib": {"name": "lib"}`, row("b", "b", `{"dependencies": {"lib": "workspace:*"}}`)),
		"a catalog range":        lock("", row("b", "b", `{"dependencies": {"missing": "catalog:"}}`)),
		"an optional and a peer": lock("", row("b", "b", `{"optionalDependencies": {"missing": "1.0.0"}, "peerDependencies": {"gone": "1.0.0"}}`)),
		"an unlinked member's own copy": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"app": "1.0.0"}}` +
			unlinked + `}, "packages": {"app": ["app@1.0.0", "", {}, ""], "./app": ["app@workspace:packages/app"], ` +
			`"./app/left": ["left@1.0.0", "", {}, ""]}}`,
		"an unlinked member's top-level copy": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"app": "1.0.0"}}` +
			unlinked + `}, "packages": {"app": ["app@1.0.0", "", {}, ""], "./app": ["app@workspace:packages/app"], ` +
			`"left": ["left@1.0.0", "", {}, ""]}}`,
		"an unlinked member with no entry": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"app": "1.0.0"}}` +
			unlinked + `}, "packages": {"app": ["app@1.0.0", "", {}, ""]}}`,
	} {
		result := parseBun([]byte(data))
		if result.Malformed || result.FormUnmodeled || result.Dropped != 0 || len(result.Entries) == 0 {
			t.Errorf("%s: %q, %+v, want read", name, briefs(result), result)
		}
	}
	for group, info := range map[string]string{
		"a dependency":           `{"dependencies": {"a": "1.0.0"}}`,
		"an optional dependency": `{"optionalDependencies": {"opt": "^1.0.0"}}`,
		"a peer":                 `{"peerDependencies": {"peer": "^1.0.0"}}`,
	} {
		for _, key := range []string{"a@b/c", "a/b@c", "a/@s", "a/@s/@t/c", "@s/c@d", "a//c", "./a/../c", "a\\u002fc"} {
			if result := parseBun([]byte(lock("", row(key, "c", info)))); !unmodeled(result) {
				t.Errorf("%s under %s: %q, %+v, want not modeled", group, key, briefs(result), result)
			}
		}
	}
	// Each walk from a key 500 packages deep tries 500 keys, so ten of them pass the work cap.
	deep := strings.Repeat("a/", 499) + "a"
	dependencies, copies := make([]string, 10), ""
	for index := range dependencies {
		dependencies[index] = `"d` + strconv.Itoa(index) + `": "1.0.0"`
		copies += row("d"+strconv.Itoa(index), "d"+strconv.Itoa(index), `{}`)
	}
	data := lock("", row(deep, "a", `{"dependencies": {`+strings.Join(dependencies, ", ")+`}}`)+copies)
	if result := parseBun([]byte(data)); !unmodeled(result) {
		t.Errorf("past the work cap: %+v, want not modeled", result)
	}
}

// TestAPnpmEntryWithNoFieldsIsCounted: a `packages:` entry of `{}` has no resolution, which pnpm
// writes in every entry, so it is counted in Dropped rather than left out of a complete listing,
// at every lockfile version and under an explicit key too. One whose key names a directory and no
// version is skipped without a count, as an entry with a resolution is.
func TestAPnpmEntryWithNoFieldsIsCounted(t *testing.T) {
	good := ":\n    resolution: {integrity: " + integrityA + "}\n"
	for _, test := range []struct {
		name, data string
		dropped    int
	}{
		{"9.0", "lockfileVersion: '9.0'\n\npackages:\n\n  bad@1.0.0: {}\n\n  good@1.0.0" + good, 1},
		{"9.0, last", "lockfileVersion: '9.0'\n\npackages:\n\n  good@1.0.0" + good + "\n  bad@1.0.0: {}\n", 1},
		{"9.0, quoted", "lockfileVersion: '9.0'\n\npackages:\n\n  '@s/bad@1.0.0': {}\n\n  good@1.0.0" + good, 1},
		{"9.0, explicit", "lockfileVersion: '9.0'\n\npackages:\n\n  ? bad@1.0.0\n  : {}\n\n  good@1.0.0" + good, 1},
		{"6.0", "lockfileVersion: '6.0'\n\npackages:\n\n  /bad@1.0.0: {}\n\n  /good@1.0.0" + good, 1},
		{"5.4", "lockfileVersion: 5.4\n\npackages:\n\n  /bad/1.0.0: {}\n\n  /good/1.0.0" + good, 1},
		{"directory", "lockfileVersion: '9.0'\n\npackages:\n\n  bad@file:packages/bad: {}\n\n  good@1.0.0" + good, 0},
	} {
		got := parsePnpm([]byte(test.data))
		if got.Malformed || got.FormUnmodeled || got.Truncated || got.Dropped != test.dropped ||
			len(got.Entries) != 1 || got.Entries[0].Name != "good" {
			t.Errorf("%s: malformed %t, unmodeled %t at %d, dropped %d, entries %+v, want good listed and %d dropped",
				test.name, got.Malformed, got.FormUnmodeled, got.ErrorLine, got.Dropped, got.Entries, test.dropped)
		}
	}
}

// TestYarnBindingValuesOutsideTheWrittenEncodingAreNotRead: Yarn writes each binding with
// querystring.stringify, so a value with a `%` not followed by two hex digits, or with escaped
// bytes that are not UTF-8, is one it never writes. Node reads such a value by the low byte of each
// character, so a `locator` with one leaves patched NULL, and an `__archiveUrl` with one is
// counted in DroppedValues and gives no host. An escaped character outside ASCII, which Yarn
// writes, is read.
func TestYarnBindingValuesOutsideTheWrittenEncodingAreNotRead(t *testing.T) {
	for _, test := range []struct {
		locator, patched, kind, host string
		droppedValues                int
	}{
		{"foo@patch:foo@npm%3A1.0.0#./a.patch::locator=app%40workspace%3A.Ċ%ZZ&version=1.0.0", "", kindRemote, "", 0},
		{"foo@patch:foo@npm%3A1.0.0#./a.patch::locator=app%40workspace%3A.%80&version=1.0.0", "", kindRemote, "", 0},
		{"foo@patch:foo@npm%3A1.0.0#./a.patch::locator=appŀworkspaceĺ.%2E%ZZ&version=1.0.0", "", kindRemote, "", 0},
		{"foo@patch:foo@npm%3A1.0.0#./a.patch::locator=app%40workspace%3Apackages%2F%C4%8A&version=1.0.0", "1", kindRemote, "", 0},
		{"foo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com%2Fpkg.tgzĿtoken=x%80", patchedNo, kindRemote, "", 1},
		{"foo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com%2Fpkg.tgz%80", patchedNo, kindRemote, "", 1},
		{"foo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com%2F%C4%8A.tgz", patchedNo, kindRemote, "example.com", 0},
	} {
		got := parseYarn([]byte("__metadata:\n  version: 8\n\n\"" + test.locator +
			"\":\n  version: 1.0.0\n  resolution: \"" + test.locator + "\"\n  linkType: hard\n"))
		if len(got.Entries) != 1 || got.Entries[0].Patched != test.patched || got.Entries[0].Kind != test.kind ||
			got.Entries[0].Host != test.host || got.DroppedValues != test.droppedValues {
			t.Errorf("%q: %+v, %d dropped values, want patched %q, kind %q, host %q and %d", test.locator,
				got.Entries, got.DroppedValues, test.patched, test.kind, test.host, test.droppedValues)
		}
	}
}

// TestNPMStoreLinkWithNoTargetIsCounted: a link into a node_modules/.store whose target has no entry,
// which arborist refuses (EMISSINGTARGET in load-virtual.js at v11.6.4 and v12.2.3) and npm never
// writes, names a package listed nowhere else, so it is counted in Dropped, in a hidden lockfile
// with no project entry too. One whose target has an entry is listed by it.
func TestNPMStoreLinkWithNoTargetIsCounted(t *testing.T) {
	root := `"": {"dependencies": {"foo": "^1.0.0"}}, `
	link := `"node_modules/foo": {"resolved": "node_modules/.store/foo/node_modules/foo", "link": true}`
	target := `, "node_modules/.store/foo/node_modules/foo": {"version": "1.0.0"}`
	for _, test := range []struct {
		packages         string
		entries, dropped int
	}{{root + link, 0, 1}, {link, 0, 1}, {root + link + target, 1, 0}, {link + target, 1, 0},
		{strings.Replace(link, "node_modules/.store", "node_modules/bar/node_modules/.store", 1), 0, 1}} {
		got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + test.packages + `}}`))
		if got.FormUnmodeled || len(got.Entries) != test.entries || got.Dropped != test.dropped {
			t.Errorf("%s: %q, %d dropped, unmodeled %t, want %d entries and %d dropped", test.packages,
				briefs(got), got.Dropped, got.FormUnmodeled, test.entries, test.dropped)
		}
	}
}

// TestNPMStoreDirectoryEntryWithAPackageIsUnmodeled: npm's linked strategy keeps no package at
// node_modules/.store/<key> itself, so an entry there that describes one withholds the file rather
// than being left out of a complete listing. The empty entry npm writes, and one with only a
// dependency flag, are not packages, and a directory there that a `file:` dependency names is
// listed through its link.
func TestNPMStoreDirectoryEntryWithAPackageIsUnmodeled(t *testing.T) {
	directory := `"node_modules/.store/%s": %s, "node_modules/.store/%[1]s/node_modules/a": {"version": "1.0.0"}`
	for _, key := range []string{"a@1.0.0-AbCd", "@s/a@1.0.0-AbCd", "bar/node_modules/.store/a@1.0.0-AbCd"} {
		for value, unmodeled := range map[string]bool{`{}`: false, `{"extraneous": true}`: false,
			`{"dev": true}`: false, `{"version": "1.0.0"}`: true, `{"name": "evil"}`: true,
			`{"version": 1}`: true, `{"integrity": "` + integrityA + `"}`: true,
			`{"resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}`: true,
			`{"resolved": "vendor/a", "link": true}`:                           true,
		} {
			packages := fmt.Sprintf(directory, key, value)
			got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {}, ` + packages + `}}`))
			if got.FormUnmodeled != unmodeled || !unmodeled && (len(got.Entries) != 1 || got.Dropped != 0) {
				t.Errorf("%s: %q, %d dropped, unmodeled %t, want unmodeled %t", packages, briefs(got),
					got.Dropped, got.FormUnmodeled, unmodeled)
			}
		}
	}
	linked := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"b": "file:node_modules/.store/b"}},
	  "node_modules/b": {"resolved": "node_modules/.store/b", "link": true}, "node_modules/.store/b": {"version": "1.0.0"}}}`))
	clean(t, linked)
	if got, want := briefs(linked), []string{"b@1.0.0 direct_root/prod local - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a linked store directory: %q, want %q", got, want)
	}
}

// TestNPMPathsAreInTheFormNpmWrites: npm writes each `packages` key and each link's `resolved` with
// Node's path.relative, so a path with a `.`, an empty name, a slash at its end or a `..` after a
// name withholds the file, in the hidden lockfile too, and every form path.relative returns is read.
func TestNPMPathsAreInTheFormNpmWrites(t *testing.T) {
	parsers := map[string]func([]byte) parseResult{"package-lock.json": parseNPM, "hidden": parseNPMHidden}
	for written, modeled := range map[string]bool{
		"..": true, "../x": true, "../../x": true, "../other/node_modules/.store/x@1.0.0-a/node_modules/x": true, "vendor/x": true,
		"D:/x": true, "//server/share/x": true, "D:/": true, "d:/": true, "//server/share/": true,
		"D:foo": true, "D:": true, "foo/D:bar": true, `a\"b`: true, `a\nb`: true, `node_modules/a\"b`: true,
		`D:\\foo`: false, `a\\b`: false, `node_modules\\a`: false, `\\`: false, `a\"\\b`: false, `a\\`: false,
		"D:/x/": false, "1:/": false, "DD:/": false, "//server/": false, "//server/share//": false,
		"//server/share/x/": false, "///": false, "//": false, "////": false, "//server/../": false, "//server": false, "//server/share": false, "//..": false,
		"//../a": false, "//../a/": false, "//../a/b": false, "//server/share/../x": false, "//server/share//x": false, "D:/../x": false,
		"D://x": false, "a:b": true, "1:/foo": true, "a:b/node_modules/x": true, "../D:/x": true, ".hidden/x": true, "..x/y": true, "x..": true,
		"node_modules/@s/x": true, "node_modules/x/node_modules/@s/y": true, "node_modules/X y(1)~'!*": true,
		"node_modules/x/lib/sub": true, "node_modules/.store/x@1.0.0-a_-B/node_modules/x": true,
		".": false, "./x": false, "x/.": false, "x/": false, "../": false, "/": false, "/x": false, "x//y": false,
		"x/..": false, "vendor/../x": false, "../x/../y": false, "node_modules/": false, "node_modules/x/": false,
		"node_modules/x/../y": false, "node_modules/./x": false, "node_modules//x": false,
		"node_modules/x/node_modules/../y": false,
	} {
		key := `"` + written + `": {"version": "1.0.0"}`
		for name, parse := range parsers {
			if got := parse([]byte(`{"lockfileVersion": 3, "packages": {` + key + `}}`)); got.FormUnmodeled == modeled {
				t.Errorf("%s, key %q: unmodeled %t, want %t", name, written, got.FormUnmodeled, !modeled)
			}
			link := `"node_modules/link": {"resolved": "` + written + `", "link": true}`
			if got := parse([]byte(`{"lockfileVersion": 3, "packages": {` + link + `}}`)); got.FormUnmodeled == modeled {
				t.Errorf("%s, link to %q: unmodeled %t, want %t", name, written, got.FormUnmodeled, !modeled)
			}
		}
	}
	// A link to a drive's or a share's root, which has no name to read, is listed by the link's.
	for _, root := range []string{"D:/", "//server/share/"} {
		got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"foo": "file:` + root + `"}},
		  "node_modules/foo": {"resolved": "` + root + `", "link": true}, "` + root + `": {"version": "1.0.0"}}}`))
		clean(t, got)
		if want := []string{"foo@1.0.0 direct_root/prod local - -"}; !reflect.DeepEqual(briefs(got), want) {
			t.Errorf("link to %s: %q, want %q", root, briefs(got), want)
		}
	}
	// A location that is not a string is counted or withheld as before, whatever its length.
	for _, location := range []string{`5`, `true`, `{}`, `[]`} {
		link := `"node_modules/link": {"resolved": ` + location + `, "link": true}`
		if got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + link + `}}`)); len(got.Entries) != 0 ||
			got.Dropped == 0 && !got.FormUnmodeled {
			t.Errorf("link to %s: %+v, want it counted or withheld", location, got)
		}
	}
}

// TestNPMDirectoryInsideAPackageHasItsOwnName: an entry for a directory inside an installed
// package, which npm writes for a `file:` dependency on one and can keep after the link to it is
// gone, has the name npm's nameFromFolder reads, its last directory with a scope above it, not the
// name of the package it is in.
func TestNPMDirectoryInsideAPackageHasItsOwnName(t *testing.T) {
	for key, want := range map[string]string{"node_modules/a/b": "b", "node_modules/a/lib/sub": "sub",
		"node_modules/a/@s/b": "@s/b", "node_modules/@s/a/b": "b", "node_modules/@s/a": "@s/a",
		"node_modules/c/node_modules/a/b": "b", "node_modules/a": "a"} {
		result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1.0.0"}},
		  "` + key + `": {"version": "1.0.0"}}}`))
		clean(t, result)
		if len(result.Entries) != 1 || result.Entries[0].Name != want {
			t.Errorf("%s: %q, want the name %q", key, briefs(result), want)
		}
	}
}

// TestNPMLinkToABundledPackage: a `file:` dependency on a package npm extracted from its parent's
// tarball links to it, and its entry has `inBundle` and no location, so it is listed by its own
// key, under its own name and as no local package, and the declaration makes it direct. One whose
// entry has neither has its directory's name, not the link's, under any node_modules directory.
func TestNPMLinkToABundledPackage(t *testing.T) {
	for _, test := range []struct{ target, entry, want string }{
		{"node_modules/p/node_modules/foo", `{"version": "1.0.0", "inBundle": true}`, "foo@1.0.0 direct_root/prod - - -"},
		{"node_modules/p/node_modules/@s/foo", `{"version": "1.0.0", "inBundle": true}`, "@s/foo@1.0.0 direct_root/prod - - -"},
		{"node_modules/p/node_modules/foo", `{"name": "real", "version": "1.0.0", "inBundle": true}`, "real@1.0.0 direct_root/prod - - -"},
		{"node_modules/p/node_modules/foo", `{"version": "1.0.0"}`, "foo@1.0.0 direct_root/prod local - -"},
		{"../foo", `{"version": "1.0.0"}`, "alias@1.0.0 direct_root/prod local - -"},
		{"../q/node_modules/foo", `{"version": "1.0.0"}`, "foo@1.0.0 direct_root/prod local - -"},
	} {
		result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"dependencies": {"alias": "file:` + test.target + `"}},
		  "node_modules/alias": {"resolved": "` + test.target + `", "link": true}, "` + test.target + `": ` + test.entry + `}}`))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{test.want}) {
			t.Errorf("%s %s: %q, want %q", test.target, test.entry, got, test.want)
		}
	}
}

// TestNPMLinkTargetsByPlaceAndRecord: every place a link's target can be, against every record
// npm writes on it (metaFromNode in shrinkwrap.js at v12.2.3), in a regular and in a hidden
// lockfile. A target in the project under any node_modules is a package in the tree, so it has its
// own row, under its own name and with its own record, in both files, and is a local package only
// when nothing on it says where it came from. Any other target is a local package listed
// through the link, but for a workspace member, and in a hidden lockfile, which has no workspace
// patterns, any directory in the project outside node_modules.
func TestNPMLinkTargetsByPlaceAndRecord(t *testing.T) {
	records := []struct{ name, record string }{
		{"none", ``},
		{"name", `, "name": "real"`},
		{"resolved", `, "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"`},
		{"integrity", `, "integrity": "` + integrityA + `"`},
		{"inBundle", `, "inBundle": true`},
		{"patched", `, "patched": {"path": "patches/foo.patch", "integrity": "` + integrityB + `"}`},
		{"resolved, integrity and patched", `, "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "integrity": "` +
			integrityA + `", "patched": {"path": "patches/foo.patch", "integrity": "` + integrityB + `"}`},
	}
	// Each row is what follows the relationship, for the records in order: the dependency type,
	// the kind, the host, the integrity columns and patched.
	inTree := []string{"foo prod local - - 0", "real prod local - - 0", "foo prod remote registry.npmjs.org - 0",
		"foo prod - - ++ 0", "foo prod - - - 0", "foo prod - - - NULL", "foo prod remote registry.npmjs.org ++ NULL"}
	inStore := append([]string{"foo prod - - - 0", "real prod - - - 0"}, inTree[2:]...)
	throughLink := func(name string) []string {
		return []string{name + " prod local - - 0", "real prod local - - 0", name + " prod local - - 0",
			name + " prod local - ++ 0", name + " prod local - - 0", name + " prod local - - NULL",
			name + " prod local - ++ NULL"}
	}
	notListed := make([]string, len(records))
	// Each place is read under every workspace pattern, and members names those that match it. An
	// exact pattern is the place's own path.
	const exact = "exact"
	patterns := []string{"packages/**", exact, "*", "*/*", "**"}
	for _, place := range []struct {
		target          string
		regular, hidden []string
		members         []string
	}{
		{"node_modules/foo", inTree, inTree, nil},
		{"node_modules/p/node_modules/foo", inTree, inTree, nil},
		{"node_modules/p/lib/foo", inTree, inTree, nil},
		{"node_modules/@s/p/foo", inTree, inTree, nil},
		{"packages/ws/node_modules/foo", inTree, inTree, nil},
		{"vendor/node_modules/foo", inTree, inTree, nil},
		{"node_modules/.store/foo@1.0.0-a/node_modules/foo", inStore, inStore, nil},
		{"packages/foo", throughLink("alias"), notListed, []string{"packages/**", exact, "*/*", "**"}},
		{"vendor/foo", throughLink("alias"), notListed, []string{exact, "*/*", "**"}},
		{"../foo", throughLink("alias"), throughLink("alias"), []string{exact}},
		{"../q/node_modules/foo", throughLink("foo"), throughLink("foo"), []string{exact}},
		{"../q/node_modules/p/lib/foo", throughLink("foo"), throughLink("foo"), []string{exact}},
		// A drive or a share is outside the project, whatever the pattern.
		{"D:/", throughLink("alias"), throughLink("alias"), nil},
		{"D:/foo", throughLink("alias"), throughLink("alias"), nil},
		{"d:/q/foo", throughLink("alias"), throughLink("alias"), nil},
		{"D:/q/node_modules/foo", throughLink("foo"), throughLink("foo"), nil},
		{"//server/share/", throughLink("alias"), throughLink("alias"), nil},
		{"//server/share/foo", throughLink("alias"), throughLink("alias"), nil},
		{"//server/share/node_modules/foo", throughLink("foo"), throughLink("foo"), nil},
		// A name with a colon is in the project unless it is a drive letter's with a slash after it.
		{"a:b", throughLink("alias"), notListed, []string{exact, "*", "**"}},
		{"D:", throughLink("alias"), notListed, []string{exact, "*", "**"}},
		{"D:foo", throughLink("alias"), notListed, []string{exact, "*", "**"}},
		{"1:/foo", throughLink("alias"), notListed, []string{exact, "*/*", "**"}},
		{"a:b/node_modules/foo", inTree, inTree, nil},
		{"1:/node_modules/foo", inTree, inTree, nil},
	} {
		for index, record := range records {
			entries := `"node_modules/alias": {"resolved": "` + place.target + `", "link": true}, "` +
				place.target + `": {"version": "1.0.0"` + record.record + `}}}`
			check := func(file string, result parseResult, relationship, row string) {
				t.Helper()
				var want, got []string
				if name, rest, listed := strings.Cut(row, " "); listed {
					want = []string{name + "@1.0.0 " + relationship + "/" + rest}
				}
				for _, entry := range result.Entries {
					patched := entry.Patched
					if patched == "" {
						patched = "NULL"
					}
					got = append(got, brief(entry)+" "+patched)
				}
				if result.FormUnmodeled || result.Dropped != 0 || !reflect.DeepEqual(got, want) {
					t.Errorf("%s, %s with %s: %q, %d dropped, unmodeled %t, want %q", file, place.target,
						record.name, got, result.Dropped, result.FormUnmodeled, want)
				}
			}
			check("hidden", parseNPMHidden([]byte(`{"lockfileVersion": 3, "packages": {`+entries)), "-", place.hidden[index])
			for _, pattern := range patterns {
				row, written := place.regular[index], pattern
				if slices.Contains(place.members, pattern) {
					row = ""
				}
				if pattern == exact {
					written = place.target
				}
				check("workspaces "+written, parseNPM([]byte(`{"lockfileVersion": 4, "packages": {"": {"workspaces": ["`+
					written+`"], "dependencies": {"alias": "file:`+place.target+`"}}, `+entries)), "direct_root", row)
			}
		}
	}
	// A target in the tree that cannot be listed is counted once, however many links it has.
	for _, record := range []string{`{}`, `{"version": 1}`, `{"version": "1.0.0", "name": 1}`} {
		for _, target := range []string{"node_modules/foo", "node_modules/p/lib/foo", "packages/ws/node_modules/foo"} {
			entries := `"node_modules/a": {"resolved": "` + target + `", "link": true}, "node_modules/b": {"resolved": "` +
				target + `", "link": true}, "` + target + `": ` + record + `}}`
			for file, result := range map[string]parseResult{
				"regular": parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {}, ` + entries)),
				"hidden":  parseNPMHidden([]byte(`{"lockfileVersion": 3, "packages": {` + entries)),
			} {
				if result.FormUnmodeled || len(result.Entries) != 0 || result.Dropped != 1 {
					t.Errorf("%s, %s %s: %q, %d dropped, want one dropped", file, target, record, briefs(result), result.Dropped)
				}
			}
		}
	}
}

// TestNPMLinkedDirectoryOutsideTheProjectDeclaresNothing: the dependencies of a `file:` directory
// on another Windows drive or a share are indirect whatever the workspace patterns, and those of
// a member are the workspace's own.
func TestNPMLinkedDirectoryOutsideTheProjectDeclaresNothing(t *testing.T) {
	for _, pattern := range []string{"*", "*/*", "**"} {
		for target, relationship := range map[string]string{"D:/foo": "indirect", "D:/": "indirect",
			"//server/share/foo": "indirect", "//server/share/": "indirect", "../foo": "indirect"} {
			got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + pattern + `"], ` +
				`"dependencies": {"foo": "file:` + target + `"}}, "node_modules/foo": {"resolved": "` + target +
				`", "link": true}, "` + target + `": {"version": "1.0.0", "dependencies": {"dep": "^1.0.0"}}, ` +
				`"node_modules/dep": {"version": "1.0.0"}}}`))
			clean(t, got)
			want := []string{"dep@1.0.0 " + relationship + "/prod - - -", "foo@1.0.0 direct_root/prod local - -"}
			if !reflect.DeepEqual(briefs(got), want) {
				t.Errorf("%s under %s: %q, want %q", target, pattern, briefs(got), want)
			}
		}
	}
	got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["*"]}, "node_modules/foo": ` +
		`{"resolved": "a:b", "link": true}, "a:b": {"name": "foo", "version": "1.0.0", "dependencies": {"dep": "^1.0.0"}}, ` +
		`"node_modules/dep": {"version": "1.0.0"}}}`))
	clean(t, got)
	if want := []string{"dep@1.0.0 direct_workspace/prod - - -"}; !reflect.DeepEqual(briefs(got), want) {
		t.Errorf("a member named a:b: %q, want %q", briefs(got), want)
	}
}

// TestNPMWorkspaceAboveTheProjectResolvesUpward: a declared name of a workspace member resolves as
// arborist's Node.resolve does (node.js at v12.2.3): in the member's own node_modules, then in that
// of each recorded directory above the member, nearest first. The project is above a member inside
// it and not above one that `../` names, so nothing in the project's node_modules is declared by
// such a member. A name found nowhere declares nothing. Each package has its own version, and
// direct lists the rows that are not indirect.
func TestNPMWorkspaceAboveTheProjectResolvesUpward(t *testing.T) {
	const other = `"node_modules/other": {"version": "9.0.0", "dependencies": {"bar": "*"}}`
	for name, test := range map[string]struct {
		root, packages string
		direct         []string
	}{
		"a root package a member above declares": {`"workspaces": ["../ws"], "dependencies": {"other": "*"}`,
			`"../ws": {"dependencies": {"bar": "*"}}, ` + other + `, "node_modules/bar": {"version": "1.0.0"}`,
			[]string{"other@9.0.0 direct_root/prod"}},
		"a root dev dependency a member above has as a peer": {`"workspaces": ["../ws"], "devDependencies": {"bar": "*"}`,
			`"../ws": {"peerDependencies": {"bar": "*"}}, "node_modules/bar": {"version": "1.0.0", "dev": true}`,
			[]string{"bar@1.0.0 direct_root/dev"}},
		"a root dev dependency a member inside has as a peer": {`"workspaces": ["ws"], "devDependencies": {"bar": "*"}`,
			`"ws": {"peerDependencies": {"bar": "*"}}, "node_modules/bar": {"version": "1.0.0", "dev": true}`,
			[]string{"bar@1.0.0 direct_root/peer"}},
		"its own node_modules": {`"workspaces": ["../ws"]`,
			`"../ws": {"dependencies": {"bar": "*"}}, "../ws/node_modules/bar": {"version": "1.0.0"}, "node_modules/bar": {"version": "2.0.0"}`,
			[]string{"bar@1.0.0 direct_workspace/prod"}},
		"two levels up": {`"workspaces": ["../../ws"]`,
			`"../../ws": {"dependencies": {"bar": "*", "top": "*"}}, "..": {}, "../node_modules/bar": {"version": "1.0.0"}, ` +
				`"../../..": {}, "../../../node_modules/top": {"version": "2.0.0"}`,
			[]string{"top@2.0.0 direct_workspace/prod"}},
		"the nearest directory above first": {`"workspaces": ["../../ws"]`,
			`"../../ws": {"dependencies": {"bar": "*", "far": "*"}}, "../..": {}, "../../node_modules/bar": {"version": "1.0.0"}, ` +
				`"../../../..": {}, "../../../../node_modules/bar": {"version": "2.0.0"}, "../../../../node_modules/far": {"version": "3.0.0"}`,
			[]string{"bar@1.0.0 direct_workspace/prod", "far@3.0.0 direct_workspace/prod"}},
		"a directory above that is not recorded": {`"workspaces": ["../ws"]`,
			`"../ws": {"dependencies": {"bar": "*"}}, "../node_modules/bar": {"version": "1.0.0"}`, nil},
		"a directory between": {`"workspaces": ["../a/b/ws"]`,
			`"../a/b/ws": {"dependencies": {"bar": "*", "far": "*", "@s/c": "*"}}, "../a": {}, "../a/node_modules/bar": {"version": "1.0.0"}, ` +
				`"../a/node_modules/@s/c": {"version": "4.0.0"}, "..": {}, "../node_modules/bar": {"version": "2.0.0"}, ` +
				`"../node_modules/far": {"version": "3.0.0"}`,
			[]string{"@s/c@4.0.0 direct_workspace/prod", "bar@1.0.0 direct_workspace/prod", "far@3.0.0 direct_workspace/prod"}},
		"a directory whose name starts the member's": {`"workspaces": ["../ws/sub"]`,
			`"../w": {}, "../w/node_modules/bar": {"version": "1.0.0"}, "../ws/sub": {"dependencies": {"bar": "*"}}`, nil},
		"the directory above as the member": {`"workspaces": [".."]`,
			`"..": {"dependencies": {"bar": "*", "far": "*"}}, "../node_modules/bar": {"version": "1.0.0"}, "node_modules/far": {"version": "2.0.0"}`,
			[]string{"bar@1.0.0 direct_workspace/prod"}},
		"a member under node_modules": {`"workspaces": ["../q/node_modules/foo"]`,
			`"../q/node_modules/foo": {"dependencies": {"bar": "*", "near": "*", "far": "*"}}, ` +
				`"../q/node_modules/foo/node_modules/bar": {"version": "1.0.0"}, "../q": {}, "../q/node_modules/near": {"version": "2.0.0"}, ` +
				`"node_modules/far": {"version": "3.0.0"}`,
			[]string{"bar@1.0.0 direct_workspace/prod", "near@2.0.0 direct_workspace/prod"}},
		"a file: directory under node_modules": {`"dependencies": {"foo": "file:../q/node_modules/foo"}`,
			`"../q/node_modules/foo": {"dependencies": {"bar": "*"}}, "../q/node_modules/foo/node_modules/bar": {"version": "1.0.0"}`, nil},
		"found nowhere, above": {`"workspaces": ["../ws"]`,
			`"../ws": {"dependencies": {"bar": "*"}}, ` + other + `, "node_modules/other/node_modules/bar": {"version": "1.0.0"}, ` +
				`"../x": {}, "../x/node_modules/bar": {"version": "2.0.0"}`, nil},
		"found nowhere, inside": {`"workspaces": ["packages/*"]`,
			`"packages/a": {"dependencies": {"bar": "*"}}, "packages/b": {}, "packages/b/node_modules/bar": {"version": "1.0.0"}, ` +
				other + `, "node_modules/other/node_modules/bar": {"version": "2.0.0"}, "..": {}, "../node_modules/bar": {"version": "3.0.0"}`, nil},
		"found nowhere, the root": {`"dependencies": {"bar": "*"}`,
			`"..": {}, "../node_modules/bar": {"version": "1.0.0"}, ` + other + `, "node_modules/other/node_modules/bar": {"version": "2.0.0"}`, nil},
		"inside and above": {`"workspaces": ["../ws", "packages/*"]`,
			`"../ws": {"dependencies": {"bar": "*"}}, "packages/a": {"dependencies": {"far": "*"}}, ` +
				`"node_modules/bar": {"version": "1.0.0"}, "node_modules/far": {"version": "2.0.0"}`,
			[]string{"far@2.0.0 direct_workspace/prod"}},
		"a drive's directory": {`"workspaces": ["D:/ws"]`,
			`"D:/ws": {"dependencies": {"bar": "*"}}, "D:/ws/node_modules/bar": {"version": "1.0.0"}, "node_modules/bar": {"version": "2.0.0"}`, nil},
		"a share's directory": {`"workspaces": ["//server/share/ws"]`,
			`"//server/share/ws": {"dependencies": {"bar": "*"}}, "//server/share/ws/node_modules/bar": {"version": "1.0.0"}, ` +
				`"node_modules/bar": {"version": "2.0.0"}`, nil},
	} {
		// Each member has a link, as npm writes one, and it is left out of direct as it is not listed.
		links := ""
		for _, target := range []string{"../ws", "ws", "../../ws", "../a/b/ws", "../ws/sub", "..", "../q/node_modules/foo",
			"packages/a", "packages/b", "D:/ws", "//server/share/ws"} {
			if strings.Contains(test.packages, `"`+target+`": {`) {
				links += `, "node_modules/link` + strconv.Itoa(len(links)) + `": {"resolved": "` + target + `", "link": true}`
			}
		}
		data := `{"lockfileVersion": 3, "packages": {"": {` + test.root + `}, ` + test.packages + links + `}}`
		got := parseNPM([]byte(data))
		var direct []string
		for _, entry := range got.Entries {
			if entry.Relationship != relationshipIndirect {
				direct = append(direct, entry.Name+"@"+entry.Version+" "+entry.Relationship+"/"+entry.DependencyType)
			}
		}
		if got.FormUnmodeled || got.Malformed || got.Truncated || got.Dropped != 0 || !reflect.DeepEqual(direct, test.direct) {
			t.Errorf("%s: %q, %d dropped, unmodeled %t, want %q", name, direct, got.Dropped, got.FormUnmodeled, test.direct)
		}
	}
}

// TestNPMEntryOutsideTheProjectReadsByItsPlace: npm copies a linked directory's `name` and `version`
// from its package.json as they are (metaFromNode in arborist's shrinkwrap.js at v12.2.3), and
// arborist 9.9.4 writes `"version": 1` for a member and a `file:` directory at
// `../q/node_modules/foo`. An entry outside the project that a link names is read the same way
// under a node_modules directory of its own as elsewhere: a member's declarations are read, a
// `file:` directory with no version it can read is skipped without a count, and an unpaired
// surrogate withholds the file. One no link names is a package, and is counted as dropped, as one
// in the project's tree is.
func TestNPMEntryOutsideTheProjectReadsByItsPlace(t *testing.T) {
	const bar = `"dependencies": {"bar": "*"}`
	for _, directory := range []string{"../foo", "../q/node_modules/foo", "D:/foo", "D:/q/node_modules/foo",
		"//server/share/foo", "//server/share/q/node_modules/foo"} {
		above, listed := strings.HasPrefix(directory, "../"), strings.Contains(directory, nodeModules)
		file := func(root, entry, link string) []byte {
			return []byte(`{"lockfileVersion": 3, "packages": {"": {` + root + `}, "` + directory + `": {` + entry + `}, "` +
				directory + `/node_modules/bar": {"version": "1.0.0"}` + link + `}}`)
		}
		link := `, "node_modules/foo": {"resolved": "` + directory + `", "link": true}`
		member, local := `"workspaces": ["`+directory+`"]`, `"dependencies": {"foo": "file:`+directory+`"}`
		for _, test := range []struct {
			name, root, entry, link string
			unmodeled, declares     bool
		}{
			{"a member's numeric version", member, `"version": 1, ` + bar, link, false, above},
			{"a member's peer in devDependencies", member, `"version": 1, "devDependencies": {"bar": "*"}, "peerDependencies": {"bar": "*"}`,
				link, false, above},
			{"a member's surrogate name", member, `"name": "\ud800", ` + bar, link, true, false},
			{"a member's surrogate declaration", member, `"dependencies": {"bar": "*", "\ud800": "*"}`, link, true, false},
			{"a file: directory's numeric version", local, `"version": 1, ` + bar, link, false, false},
			{"a file: directory's object version", local, `"version": {"a": 1}`, link, false, false},
		} {
			got := parseNPM(file(test.root, test.entry, test.link))
			direct := false
			for _, entry := range got.Entries {
				direct = direct || entry.Name == "bar" && entry.Relationship == relationshipDirectWorkspace
			}
			// A member on another drive or share is not one to npm, so its link is a local package's.
			if got.FormUnmodeled != test.unmodeled || got.Malformed || got.Truncated || got.Dropped != 0 ||
				direct != test.declares || !test.unmodeled && len(got.Entries) != 1 {
				t.Errorf("%s, %s: %q, %d dropped, unmodeled %t, want none dropped, unmodeled %t, bar declared %t", directory,
					test.name, briefs(got), got.Dropped, got.FormUnmodeled, test.unmodeled, test.declares)
			}
		}
		if !listed {
			continue
		}
		for _, entry := range []string{`"version": 1`, `"version": "1.0.0", "name": 7`, `"version": "\ud800"`} {
			if got := parseNPM(file(`"dependencies": {}`, entry, "")); got.FormUnmodeled || got.Dropped != 1 || len(got.Entries) != 1 {
				t.Errorf("%s with no link, {%s}: %q, %d dropped, unmodeled %t, want one dropped and bar", directory, entry,
					briefs(got), got.Dropped, got.FormUnmodeled)
			}
		}
	}
	for directory, dropped := range map[string]bool{"packages/a/node_modules/": true, "../q/node_modules/": false,
		"D:/q/node_modules/": false, "../": false} {
		got := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {}, "` + directory + `\ud800": {"version": "1.0.0"}}}`))
		if got.FormUnmodeled == dropped || dropped != (got.Dropped == 1) {
			t.Errorf("a key of an unpaired surrogate in %s: %d dropped, unmodeled %t, want dropped %t", directory, got.Dropped,
				got.FormUnmodeled, dropped)
		}
	}
}

// TestNPMWalkAboveTheProjectIsBounded: each directory above a member is charged as a declared name,
// and a recorded path of `..` directories too long to combine with a name truncates the file, for a
// member above the project only.
func TestNPMWalkAboveTheProjectIsBounded(t *testing.T) {
	parse := func(workspace, above string) parseResult {
		return parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + workspace + `"]}, "` + workspace +
			`": {"dependencies": {"bar": "*"}}, "node_modules/ws": {"resolved": "` + workspace + `", "link": true}, "` + above +
			`": {}, "` + above + `/node_modules/bar": {"version": "1.0.0"}}}`))
	}
	climb := func(levels int) string { return strings.Repeat("../", levels-1) + ".." }
	for _, test := range []struct {
		workspace, above, relationship string
		truncated                      bool
	}{
		{"../ws", climb(20), relationshipDirectWorkspace, false},
		{"../ws", climb(maxResolvedLen), relationshipIndirect, true},
		{"ws", climb(maxResolvedLen), relationshipIndirect, false},
	} {
		got := parse(test.workspace, test.above)
		if got.FormUnmodeled || got.Truncated != test.truncated || len(got.Entries) != 1 ||
			got.Entries[0].Relationship != test.relationship {
			t.Errorf("%s with %d bytes of `..`: %q, truncated %t, want bar %s, truncated %t", test.workspace,
				len(test.above), briefs(got), got.Truncated, test.relationship, test.truncated)
		}
	}
}

// TestPnpmKeysInLexicalOrder: pnpm 3 to 5 write a document's top-level keys in lexical order
// (`sortKeys: true` in lockfile-file's write.ts at v3.0.0 and v5.18.9), so `dependencies`,
// `devDependencies` and `importers` come before the lockfileVersion of 5, 5.1 or 5.2. pnpm 6 and
// later write lockfileVersion first, so the same order with a later version is not modeled, and a
// dependency written as a mapping, the 6.0 form, is not modeled in either.
func TestPnpmKeysInLexicalOrder(t *testing.T) {
	packages := "packages:\n  /bar/2.0.0:\n    dev: true\n    resolution:\n      integrity: " + integrityB +
		"\n  /foo/1.0.0:\n    dependencies:\n      bar: 2.0.0\n    dev: false\n    resolution:\n      integrity: " + integrityA + "\n"
	project := func(version string) string {
		return "dependencies:\n  foo: 1.0.0\ndevDependencies:\n  bar: 2.0.0\nlockfileVersion: " + version + "\n" + packages +
			"specifiers:\n  bar: ^2.0.0\n  foo: ^1.0.0\n"
	}
	workspace := func(version string) string {
		return "importers:\n  .:\n    dependencies:\n      foo: 1.0.0\n    specifiers:\n      foo: ^1.0.0\n  packages/a:\n" +
			"    devDependencies:\n      bar: 2.0.0\n    specifiers:\n      bar: ^2.0.0\nlockfileVersion: " + version + "\n" + packages
	}
	for _, version := range []string{"5", "5.1", "5.2"} {
		for want, data := range map[string]string{"direct_root/dev": project(version), "direct_workspace/dev": workspace(version)} {
			got := parsePnpm([]byte(data))
			if got.FormUnmodeled || got.Malformed || len(got.Entries) != 2 || got.Dropped != 0 ||
				got.Entries[0].Relationship+"/"+got.Entries[0].DependencyType != want ||
				got.Entries[1].Relationship+"/"+got.Entries[1].DependencyType != "direct_root/prod" {
				t.Errorf("%s: %q, unmodeled %t at line %d, want bar %s and foo direct_root/prod", version, briefs(got),
					got.FormUnmodeled, got.ErrorLine, want)
			}
		}
	}
	mapping := strings.Replace(project("5.1"), "  foo: 1.0.0\n", "  foo:\n    specifier: ^1.0.0\n    version: 1.0.0\n", 1)
	for name, data := range map[string]string{"5.3": project("5.3"), "5.4": workspace("5.4"), "'6.0'": project("'6.0'"),
		"'9.0'": workspace("'9.0'"), "a mapping": mapping, "a later key first": "packages: {}\nlockfileVersion: 5.1\n",
		"a setup document": "---\n" + project("5.1")} {
		if got := parsePnpm([]byte(data)); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want not modeled", name, got)
		}
	}
	if got := parsePnpm([]byte("dependencies:\n  foo: 1.0.0\n" + packages)); !got.Malformed {
		t.Errorf("no version: %+v, want malformed", got)
	}
}

// TestPnpmTarballWithAFragment: pnpm 3 to 8 name a tarball by its URL without the scheme, the
// fragment included (tarball-resolver at v3.0.0 and v8.15.9), so an importer's version with a `#`
// after a host and a path is that package, and one with a `#` after a version is not modeled.
func TestPnpmTarballWithAFragment(t *testing.T) {
	for value, read := range map[string]bool{
		"@registry.yarnpkg.com/a/-/a-1.0.0.tgz#5f9e": true, "registry.yarnpkg.com/a/-/a-1.0.0.tgz#5f9e": true,
		"@localhost+4873/a/-/a-1.0.0.tgz#5f9e": true, "1.0.0#note": false, "@s/a@1.0.0#note": false,
	} {
		got := parsePnpm([]byte("lockfileVersion: '6.0'\n\ndependencies:\n  a:\n    specifier: x\n    version: '" + value +
			"'\n\npackages:\n\n  '" + value + "':\n    resolution: {tarball: https://registry.yarnpkg.com/a/-/a-1.0.0.tgz}\n" +
			"    name: a\n    version: 1.0.0\n    dev: false\n"))
		if got.FormUnmodeled == read || read && (len(got.Entries) != 1 || got.Entries[0].Relationship != relationshipDirectRoot) {
			t.Errorf("%s: %q, unmodeled %t, want read %t", value, briefs(got), got.FormUnmodeled, read)
		}
	}
}

// TestPnpmVariantIntegrityIsAResolutionsString: only a string under a variant's own resolution records
// an integrity. A command named integrity, or one under targets, does not, and neither does an
// empty string, while a value pnpm does not read as a string withholds the file.
func TestPnpmVariantIntegrityIsAResolutionsString(t *testing.T) {
	file := func(first, second string) []byte {
		variant := func(resolution string) string {
			return "        - resolution:\n            archive: zip\n" + resolution + "            type: binary\n" +
				"            url: https://example.com/a.zip\n          targets:\n            - cpu: x64\n              os: linux\n"
		}
		return []byte("lockfileVersion: '9.0'\n\npackages:\n\n  node@runtime:24.15.0:\n    resolution:\n" +
			"      type: variations\n      variants:\n" + variant(first) + variant(second) + "    version: 24.15.0\n")
	}
	field := func(value string) string { return "            integrity:" + value + "\n" }
	for text, recorded := range map[string]bool{
		"": false, field(" ''"): false, field(` ""`): false, field(" " + integrityA): true,
		field(" '" + integrityA + "'"):                                               true,
		"            bin:\n              integrity: bin/a\n":                         false,
		"            bin:\n              integrity: bin/a\n" + field(" "+integrityA): true,
	} {
		for _, data := range [][]byte{file(text, ""), file("", text)} {
			got := parsePnpm(data)
			if got.FormUnmodeled || got.Malformed || len(got.Entries) != 1 || got.Dropped+got.DroppedValues != 0 ||
				got.Entries[0].IntegrityRecorded != recorded || got.Entries[0].Integrity != "" {
				t.Errorf("%q: %+v, want one row with integrity recorded %t", text, got, recorded)
			}
		}
	}
	for _, text := range []string{field(""), field(" null"), field(" ~"), field(" true"), field(" false"),
		field(" 1"), field(" 1.5"), field(" 2026-01-01"), field("\n              a: b"),
		field("\n              - a")} {
		for _, data := range [][]byte{file(text, ""), file("", text)} {
			if got := parsePnpm(data); !got.FormUnmodeled || len(got.Entries) != 0 {
				t.Errorf("%q: %+v, want the file withheld", text, got)
			}
		}
	}
	list := "lockfileVersion: '9.0'\n\npackages:\n\n  node@runtime:24.15.0:\n    resolution:\n      type: variations\n      variants:\n"
	for name, variant := range map[string]string{
		"a scalar resolution":   "        - resolution: null\n",
		"an item column":        "          - resolution:\n              integrity: " + integrityA + "\n",
		"a wide item":           "        -   resolution:\n              integrity: " + integrityA + "\n",
		"a field column":        "        - resolution:\n              integrity: " + integrityA + "\n",
		"a list for a mapping":  "        - resolution:\n            - integrity: " + integrityA + "\n",
		"a second item's width": "        - resolution:\n            archive: zip\n        -  resolution:\n             integrity: " + integrityA + "\n",
	} {
		if got := parsePnpm([]byte(list + variant + "    version: 24.15.0\n")); !got.FormUnmodeled || len(got.Entries) != 0 {
			t.Errorf("%s: %+v, want the file withheld", name, got)
		}
	}
}

// TestPnpmVariantKeys: every key pnpm writes in a runtime's variant, against each form pnpm does not
// write it in: with no value, null, of another type and at another column. Each withholds the file,
// in the last variant and in one before it. A variant without its resolution or its targets does
// too, and one without another key is read, as no column reports one but integrity_recorded.
func TestPnpmVariantKeys(t *testing.T) {
	const resolution, targets = "        - resolution:\n", "          targets:\n"
	const cpu, second = "            - cpu: x64\n", "            - cpu: arm64\n              os: linux\n"
	const field, below = "            ", "              "
	lines := []string{resolution, field + "archive: zip\n", field + "bin:\n", below + "node: bin/node\n",
		field + "integrity: " + integrityA + "\n", field + "prefix: node-v24.15.0-win-x64\n", field + "type: binary\n",
		field + "url: https://example.com/a.zip\n", targets, cpu, below + "os: linux\n", below + "libc: musl\n", second}
	variant := func(at int, line string) string {
		changed := slices.Clone(lines)
		if at >= 0 {
			changed[at] = line
		}
		return strings.Join(changed, "")
	}
	parse := func(variants string) parseResult {
		return parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n  node@runtime:24.15.0:\n    resolution:\n" +
			"      type: variations\n      variants:\n" + variants + "    version: 24.15.0\n"))
	}
	whole := variant(-1, "")
	read := func(name, variants string, recorded bool) {
		t.Helper()
		got := parse(variants)
		if got.FormUnmodeled || got.Malformed || got.Dropped+got.DroppedValues != 0 || len(got.Entries) != 1 ||
			got.Entries[0].IntegrityRecorded != recorded {
			t.Errorf("%s: %+v, want one row with integrity recorded %t", name, got, recorded)
		}
	}
	withheld := func(name, changed string) {
		t.Helper()
		for position, variants := range map[string]string{"alone": changed, "first": changed + whole, "last": whole + changed} {
			if got := parse(variants); !got.FormUnmodeled && !got.Malformed || len(got.Entries) != 0 {
				t.Errorf("%s, %s: %+v, want the file withheld", name, position, got)
			}
		}
	}
	read("as pnpm writes it", whole+whole, true)
	read("a string bin", strings.Replace(whole, "bin:\n"+below+"node: bin/node\n", "bin: deno\n", 1), true)
	for _, key := range []struct {
		name   string
		at     int
		absent bool
	}{{"archive", 1, true}, {"integrity", 4, true}, {"prefix", 5, true}, {"type", 6, true}, {"url", 7, true},
		{"cpu", 9, false}, {"os", 10, true}, {"libc", 11, true}} {
		line := lines[key.at]
		before, _, _ := strings.Cut(line, ": ")
		if key.absent {
			read(key.name+" absent", variant(key.at, ""), key.name != "integrity")
		}
		for name, value := range map[string]string{"bare": "", "null": " null", "tilde": " ~", "number": " 1",
			"boolean": " true", "flow list": " []", "flow mapping": " {}", "comment": " # c",
			"list below": "\n" + below + "  - a", "mapping below": "\n" + below + "  a: b", "value below": "\n" + below + "  a"} {
			withheld(key.name+" "+name, variant(key.at, before+":"+value+"\n"))
		}
		withheld(key.name+" one column right", variant(key.at, " "+line))
		withheld(key.name+" one column left", variant(key.at, line[1:]))
		// After bin's commands, a key two columns right is a command, as TestPnpmVariantIntegrityIsAResolutionsString reads it.
		if key.name == "integrity" {
			read("a command named integrity", variant(key.at, "  "+line), false)
		} else {
			withheld(key.name+" two columns right", variant(key.at, "  "+line))
		}
		withheld(key.name+" two columns left", variant(key.at, line[2:]))
	}
	bin := strings.Join(lines[2:4], "")
	resolved, targeted := strings.Join(lines[:8], ""), strings.Join(lines[8:], "")
	fields := strings.Join(lines[1:8], "")
	read("bin absent", strings.Replace(whole, bin, "", 1), true)
	withheld("resolution absent", "        - "+strings.TrimLeft(targeted, " "))
	withheld("targets absent", resolved)
	for name, value := range map[string]string{"bare": "", "null": " null", "tilde": " ~", "number": " 1", "string": " a",
		"empty string": " ''", "boolean": " true", "flow list": " []", "flow mapping": " {}", "comment": " # c"} {
		withheld("resolution "+name, "        - resolution:"+value+"\n"+targeted)
		withheld("targets "+name, resolved+"          targets:"+value+"\n")
		withheld("targets "+name+" before resolution", "        - targets:"+value+"\n          resolution:\n"+fields)
		if name != "string" && name != "empty string" {
			withheld("bin "+name, strings.Replace(whole, bin, field+"bin:"+value+"\n", 1))
		}
		if name != "string" && name != "empty string" {
			withheld("a bin command "+name, strings.Replace(whole, "node: bin/node", "node:"+value, 1))
		}
	}
	for name, changed := range map[string]string{
		"resolution a list":             "        - resolution:\n            - type: binary\n" + targeted,
		"resolution one column right":   strings.Replace(whole, "- resolution", "-  resolution", 1),
		"resolution two columns left":   strings.Replace(whole, "        - resolution", "      - resolution", 1),
		"resolution fields right":       "        - resolution:\n" + strings.ReplaceAll("\n"+strings.TrimSuffix(fields, "\n"), "\n", "\n  ")[1:] + "\n" + targeted,
		"targets a mapping":             resolved + targets + "            cpu: x64\n",
		"targets a mapping deeper":      resolved + targets + "              cpu: x64\n",
		"targets a list of strings":     resolved + targets + "            - x64\n",
		"targets at its own column":     resolved + targets + "          - cpu: x64\n",
		"targets items deeper":          resolved + targets + "              - cpu: x64\n",
		"targets one column right":      strings.Replace(whole, "  targets", "   targets", 1),
		"targets one column left":       strings.Replace(whole, "  targets", " targets", 1),
		"bin a list":                    strings.Replace(whole, "node: bin/node", "- bin/node", 1),
		"a bin command one column left": strings.Replace(whole, " node: bin/node", "node: bin/node", 1),
		"a bin command below":           strings.Replace(whole, "node: bin/node", "node:\n                a: b", 1),
		"bin at the variant's column":   strings.Replace(whole, "            bin:\n              node: bin/node", "          bin:\n            node: bin/node", 1),
	} {
		withheld(name, changed)
	}
	read("targets before resolution", "        - "+strings.TrimLeft(targeted, " ")+"          resolution:\n"+fields, true)
}

// TestPnpmSnapshotWithNoPackagesEntryIsCounted: pnpm writes a `packages:` entry for every snapshot, so
// a package only `snapshots:` names is counted once, however many peer variants it has, from a
// registry, a tarball or git, and one whose key names a directory is skipped. An entry of `{}` is
// counted the same way, in each lockfile version. A tarball or git entry with a `resolution` and no
// version, which pnpm writes for a package.json with none, is skipped. Peer variants and patched snapshots of a
// listed package are not counted, and a package with no snapshot is still listed.
func TestPnpmSnapshotWithNoPackagesEntryIsCounted(t *testing.T) {
	entry := func(key string) string { return "  " + key + ":\n    resolution: {integrity: " + integrityA + "}\n" }
	listed := entry("a@1.0.0")
	for name, test := range map[string]struct {
		packages, snapshots string
		entries, dropped    int
	}{
		"every snapshot listed":    {listed, "  a@1.0.0: {}\n", 1, 0},
		"peer variants":            {listed, "  a@1.0.0(b@1.0.0): {}\n  a@1.0.0(b@2.0.0(c@1.0.0)): {}\n", 1, 0},
		"a patched snapshot":       {listed, "  a@1.0.0(patch_hash=abc)(b@1.0.0): {}\n", 1, 0},
		"a patched packages key":   {entry("a@1.0.0(patch_hash=abc)"), "  a@1.0.0(patch_hash=abc): {}\n", 1, 0},
		"a package, no snapshot":   {listed + entry("b@1.0.0"), "  a@1.0.0: {}\n", 2, 0},
		"one not listed":           {listed, "  a@1.0.0: {}\n  b@1.0.0: {}\n", 1, 1},
		"another version":          {listed, "  a@1.0.0: {}\n  a@2.0.0: {}\n", 1, 1},
		"peer variants not listed": {listed, "  a@1.0.0: {}\n  '@s/b@1.0.0(c@1.0.0)': {}\n  '@s/b@1.0.0(c@2.0.0)': {}\n", 1, 1},
		"a patched one not listed": {listed, "  a@1.0.0: {}\n  b@1.0.0(patch_hash=abc): {}\n", 1, 1},
		"a long key not listed":    {listed, "  a@1.0.0: {}\n  ? b@1.0.0(c@1.0.0)\n  : {}\n", 1, 1},
		"a named registry's":       {listed, "  a@1.0.0: {}\n  b@work:1.0.0: {}\n", 1, 1},
		"a directory":              {listed, "  a@1.0.0: {}\n  b@file:packages/b(c@1.0.0): {}\n  c@link:../c: {}\n", 1, 0},
		"a tarball":                {listed, "  a@1.0.0: {}\n  b@https://example.com/b.tgz(c@1.0.0): {}\n", 1, 1},
		"a file tarball":           {listed, "  a@1.0.0: {}\n  b@file:b.tgz: {}\n  c@file:../c.tar.gz(d@1.0.0): {}\n  d@file:D.TAR: {}\n", 1, 3},
		"a git source": {listed, "  a@1.0.0: {}\n  b@https://codeload.github.com/o/b/tar.gz/abc: {}\n" +
			"  c@git+https://example.com/c.git#abc: {}\n", 1, 2},
		"a runtime": {listed, "  a@1.0.0: {}\n  node@runtime:24.15.0: {}\n", 1, 1},
		"a versionless tarball": {listed + "  b@https://example.com/b.tgz:\n    resolution: {tarball: https://example.com/b.tgz}\n" +
			"  c@git+https://example.com/c.git#abc:\n    resolution: {commit: abc, repo: https://example.com/c.git, type: git}\n",
			"  a@1.0.0: {}\n  b@https://example.com/b.tgz: {}\n  c@git+https://example.com/c.git#abc: {}\n", 1, 0},
		"no packages at all": {"", "  a@1.0.0: {}\n  b@1.0.0: {}\n", 0, 2},
	} {
		data := "lockfileVersion: '9.0'\n\n"
		if test.packages != "" {
			data += "packages:\n\n" + test.packages + "\n"
		}
		got := parsePnpm([]byte(data + "snapshots:\n\n" + test.snapshots))
		if got.FormUnmodeled || got.Malformed || len(got.Entries) != test.entries || got.Dropped != test.dropped {
			t.Errorf("%s: %q, %d dropped, %+v, want %d entries and %d dropped", name, briefs(got), got.Dropped,
				got, test.entries, test.dropped)
		}
	}
	for version, keys := range map[string]map[string]int{
		"'9.0'": {"b@1.0.0": 1, "b@work:1.0.0": 1, "b@https://example.com/b.tgz": 1, "b@file:b.tgz": 1, "b@file:../b.tar.gz": 1,
			"b@https://codeload.github.com/o/b/tar.gz/abc": 1, "b@git+https://example.com/b.git#abc": 1, "'@s/b@file:b.tgz'": 1,
			"node@runtime:24.15.0": 1, "b@file:../b": 0, "'@s/b@file:b'": 0, "b@link:../b": 0},
		"'6.0'": {"/b@1.0.0": 1, "'@example.com/b.tgz'": 1, "file:b.tgz": 1, "file:b.tgz(c@1.0.0)": 1,
			"github.com/o/b/abc": 1, "file:../b": 0, "file:../b(c@1.0.0)": 0, "link:../b": 0},
		"5.4": {"/b/1.0.0": 1, "'@example.com/b.tgz'": 1, "file:b.tgz": 1, "github.com/o/b/abc": 1, "file:../b": 0, "file:b": 0},
	} {
		for key, dropped := range keys {
			got := parsePnpm([]byte("lockfileVersion: " + version + "\n\npackages:\n\n  " + key + ": {}\n"))
			if got.FormUnmodeled || got.Malformed || len(got.Entries) != 0 || got.Dropped != dropped {
				t.Errorf("%s, %s of {}: %+v, want %d dropped", version, key, got, dropped)
			}
		}
	}
}

// TestPnpmRuntimeVariants: the runtime pnpm 10.14 and later write for `devEngines.runtime`, with a
// `variants:` list of one download per platform, is one row beside the registry packages, recorded
// with an integrity and none given, as each variant has its own. A `variants:` in a form pnpm does
// not write withholds the file.
func TestPnpmRuntimeVariants(t *testing.T) {
	variant := func(bin string) string {
		return "        - resolution:\n            archive: zip\n            bin:" + bin + "\n            integrity: " +
			integrityA + "\n            type: binary\n            url: https://example.com/a.zip\n" +
			"          targets:\n            - cpu: x64\n              os: linux\n              libc: musl\n" +
			"            - cpu: arm64\n              os: linux\n"
	}
	file := func(resolution string) []byte {
		return []byte("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      kept:\n" +
			"        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n      node:\n" +
			"        specifier: runtime:24.15.0\n        version: runtime:24.15.0\n\npackages:\n\n" +
			"  kept@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
			"  node@runtime:24.15.0:\n    resolution:\n" + resolution + "    version: 24.15.0\n    hasBin: true\n\n" +
			"  zed@2.0.0:\n    resolution: {integrity: " + integrityC + "}\n\n" +
			"snapshots:\n\n  kept@1.0.0: {}\n\n  node@runtime:24.15.0: {}\n\n  zed@2.0.0: {}\n")
	}
	typed := "      type: variations\n      variants:\n"
	got := parsePnpm(file(typed + variant("\n              node: bin/node") + variant(" deno")))
	want := []string{"kept@1.0.0 direct_root/prod remote - ++", "node@24.15.0 direct_root/dev remote - +",
		"zed@2.0.0 indirect/- remote - ++"}
	if !reflect.DeepEqual(briefs(got), want) || got.FormUnmodeled || got.Dropped+got.DroppedValues != 0 {
		t.Fatalf("%q, %+v, want %q", briefs(got), got, want)
	}
	if node := got.Entries[1]; !node.IntegrityRecorded || node.Integrity != "" || node.Host != "" {
		t.Errorf("node = %+v, want an integrity recorded and none given", node)
	}
	for name, resolution := range map[string]string{
		"no type":         "      variants:\n" + variant(" deno"),
		"another type":    "      type: binary\n      variants:\n" + variant(" deno"),
		"nothing below":   typed,
		"a mapping":       typed + "        a: b\n",
		"after a comment": typed + "        # c\n        a: b\n",
		"a scalar item":   typed + "        - a\n",
		"a nested list":   typed + "        - - a: b\n",
		"a flow value":    typed + "        - resolution: {type: binary}\n",
		"a refused value": typed + "        - resolution: @a\n",
		"a second colon":  typed + "        - resolution: a: b\n",
		"a wrong column":  typed + variant(" deno") + "         os: linux\n",
		"a repeated key":  typed + "        - a: b\n          a: c\n",
		"a single binary": "      archive: zip\n      bin:\n        node: bin/node\n      type: binary\n",
	} {
		if got := parsePnpm(file(resolution)); !got.FormUnmodeled && !got.Malformed || len(got.Entries) != 0 {
			t.Errorf("%s: %q, want the file withheld", name, briefs(got))
		}
	}
}
