package js_packages

import (
	"os"
	"path"
	"path/filepath"
	"testing"
)

// realFixture is one unmodified file under testdata/real, the source-file name parseFile reads it
// as, and what it must list. Each count is derived from the file: its package records, less the
// ones the format says are the project's own code or not listed, less the records of one artifact
// that merge.
type realFixture struct {
	dir     string
	source  string
	entries int
	spots   []realSpot
	// absent are names the file records that are never listed.
	absent []string
	// check, when set, checks the rest of the result.
	check func(t *testing.T, result parseResult)
}

// realSpot is one listed row checked against the file. The name, version and kind find the row,
// so they are exact. Any other field of `*` is not checked, and "" expects an empty value.
type realSpot struct {
	name, version, relationship, dependencyType, kind, host, installScript string
}

// realLockfiles are the lockfiles of testdata/real.
var realLockfiles = []realFixture{
	// 1001 `packages` records, all with a semantic version. 83 of them repeat the identifier and
	// integrity of another record under a nested key, and merge.
	{dir: "bun-v0/hono-first-text-lockfile", source: bunLockFile, entries: 918, spots: []realSpot{
		{"@hono/node-server", "1.13.5", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
		{"typescript", "5.6.2", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
		{"esbuild", "0.21.5", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 10 records. `@std/cli` is an alias of `@jsr/std__cli@1.0.25` with the same integrity and
	// merges with it, and the alias makes it direct_root. typescript is a root peerDependency.
	{dir: "bun-v1/axhxrx-script-small", source: bunLockFile, entries: 9, spots: []realSpot{
		{"@jsr/std__cli", "1.0.25", relationshipDirectRoot, dependencyTypeProd, kindRemote,
			"npm.jsr.io", ""},
		{"typescript", "5.9.3", relationshipDirectRoot, dependencyTypePeer, kindRemote, "", ""},
		{"undici-types", "7.16.0", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 18 records, each listed.
	{dir: "bun-v2/yugen-tui-small", source: bunLockFile, entries: 18, spots: []realSpot{
		{"@opentui/core", "0.9.12", relationshipDirectRoot, dependencyTypeProd, kindRemote, "", ""},
		{"@opentui/core-darwin-arm64", "0.9.12", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 553 records: 5 are workspace members, with a `workspace:` identifier, and 7 repeat another
	// artifact under a nested key. `@mdream/js` is patched by `patchedDependencies` and declared
	// through a catalog by a workspace member.
	{dir: "bun-v2/solidjs-overrides-patches", source: bunLockFile, entries: 541, spots: []realSpot{
		{"@mdream/js", "2.2.0", relationshipDirectWorkspace, dependencyTypeProd, kindRemote, "", ""},
		{"@solidjs/signals", "2.0.3", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 25 records, each listed.
	{dir: "bun-v3/sarclib-small", source: bunLockFile, entries: 25, spots: []realSpot{
		{"typedoc", "0.28.20", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
		{"yaml", "2.9.1", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 99 records: 10 are workspace members.
	{dir: "bun-v3/grokbot-workspaces", source: bunLockFile, entries: 89, spots: []realSpot{
		{"@hpke/core", "1.10.1", relationshipDirectWorkspace, dependencyTypeProd, kindRemote, "", ""},
		{"@types/bun", "1.4.5", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
	}},
	// 24 `dependencies` records, all dev. Version 1 records no relationship or install script.
	{dir: "npm-lock-v1/flying-tower", source: packageLockFile, entries: 24, spots: []realSpot{
		{"rollup", "2.23.0", "", dependencyTypeDev, kindRemote, "registry.npmjs.org", ""},
		{"fsevents", "2.1.3", "", dependencyTypeDev, kindRemote, "registry.npmjs.org", ""},
	}},
	// Three links, each to a member of the root's `packages/*` workspaces.
	{dir: "npm-lock-v2/hydration-wasm-workspaces", source: packageLockFile, entries: 0,
		absent: []string{"@galacticcouncil/math-lbp", "@galacticcouncil/math-xyk"}},
	// 60 keys under node_modules, all from the registry.
	{dir: "npm-lock-v2/laminext", source: packageLockFile, entries: 60, spots: []realSpot{
		{"jsdom", "21.1.0", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"registry.npmjs.org", installScriptNo},
		{"acorn", "8.8.2", relationshipIndirect, dependencyTypeDev, kindRemote, "registry.npmjs.org",
			installScriptNo},
	}},
	// Three registry packages and a link to `../boxicons-core`, a file: directory dependency
	// outside the project, listed as local. npm writes `dev` on the link's target, not on the
	// link, and the target's flags give its dependency type.
	{dir: "npm-lock-v3/boxicons-file-link", source: packageLockFile, entries: 4, spots: []realSpot{
		{"@boxicons/core", "1.0.4", relationshipDirectRoot, dependencyTypeDev, kindLocal, "",
			installScriptNo},
		{"typescript", "5.9.3", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"registry.npmjs.org", installScriptNo},
		{"undici-types", "6.21.0", relationshipIndirect, dependencyTypeDev, kindRemote,
			"registry.npmjs.org", installScriptNo},
	}},
	// 13 links: 4 to members of `packages/*`, not listed, and 9 to file: directories outside the
	// project, listed as local. The root declares the 9 in devDependencies, and each target
	// records `dev`.
	{dir: "npm-lock-v3/tsumo-workspaces-and-file-links", source: packageLockFile, entries: 9,
		spots: []realSpot{
			{"@tsonic/tsts", "0.0.0", relationshipDirectRoot, dependencyTypeDev, kindLocal, "",
				installScriptNo},
			{"@tsonic/cli", "0.0.1", relationshipDirectRoot, dependencyTypeDev, kindLocal, "",
				installScriptNo},
		},
		absent: []string{"tsumo-cli", "@tsumo/engine"}},
	// 337 nested `dependencies` records with no lockfileVersion, the version 1 layout. 22 repeat
	// the version and location of another and merge. Nothing records an integrity.
	{dir: "npm-shrinkwrap-legacy/solid", source: shrinkwrapFile, entries: 315, spots: []realSpot{
		{"abbrev", "1.0.9", "", dependencyTypeProd, kindRemote, "registry.npmjs.org", ""},
		{"node-sass", "4.5.0", "", dependencyTypeProd, kindRemote, "registry.npmjs.org", ""},
	}},
	// 99 keys under node_modules. hammerjs is from git and records `1.0.7dev`, not a semantic
	// version, so it is skipped without a count.
	{dir: "npm-shrinkwrap-v3/skifree", source: shrinkwrapFile, entries: 98, spots: []realSpot{
		{"esbuild", "0.27.3", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"registry.npmjs.org", installScriptYes},
		{"br-mousetrap", "1.1.3", relationshipDirectRoot, dependencyTypeProd, kindRemote,
			"registry.npmjs.org", installScriptNo},
		{"fsevents", "2.3.3", relationshipIndirect, dependencyTypeDev, kindRemote,
			"registry.npmjs.org", installScriptYes},
	}, absent: []string{"hammerjs"}},
	// 51 `packages` keys, each from registry.npmmirror.com.
	{dir: "pnpm-5.4/loro-wasm-mirror", source: pnpmLockFile, entries: 51, spots: []realSpot{
		{"vite-plugin-wasm", "3.2.2", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"registry.npmmirror.com", installScriptNo},
		{"esbuild", "0.17.12", relationshipIndirect, dependencyTypeDev, kindRemote,
			"registry.npmmirror.com", installScriptYes},
	}},
	// 8 `packages` keys. typescript records only an integrity, so it has no host.
	{dir: "pnpm-6.0/react-render-mirror", source: pnpmLockFile, entries: 8, spots: []realSpot{
		{"react", "18.2.0", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"registry.npmmirror.com", installScriptNo},
		{"typescript", "5.8.3", relationshipDirectRoot, dependencyTypeDev, kindRemote, "",
			installScriptNo},
		{"js-tokens", "4.0.0", relationshipIndirect, dependencyTypeDev, kindRemote,
			"registry.npmmirror.com", installScriptNo},
	}},
	// 72 `packages` keys. Five are codeload.github.com tarballs keyed by URL, each recording a
	// semantic version, and two of them are both mw-rando 1.0.0 from different commits.
	{dir: "pnpm-9.0/ccmultiworld-url-deps", source: pnpmLockFile, entries: 72, spots: []realSpot{
		{"ccmodmanager", "1.2.1", relationshipDirectRoot, dependencyTypeDev, kindRemote,
			"codeload.github.com", ""},
		{"archipelago.js", "2.1.0", relationshipDirectRoot, dependencyTypeProd, kindRemote, "", ""},
	}},
	// 42 `packages` keys.
	{dir: "pnpm-9.0/lavaclient-workspaces", source: pnpmLockFile, entries: 42, spots: []realSpot{
		{"discord.js", "14.25.1", relationshipDirectWorkspace, dependencyTypeDev, kindRemote, "", ""},
		{"prettier", "3.8.1", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
	}},
	// 231 entries: 227 from the registry and 4 `link:` ranges, local with no resolved location.
	{dir: "yarn-classic-v1/ob-kb-funnel-link", source: yarnLockFile, entries: 231, spots: []realSpot{
		{"@kbn/expect", "0.0.0", "", "", kindLocal, "", ""},
		{"@babel/code-frame", "7.5.5", "", "", kindRemote, "registry.yarnpkg.com", ""},
	}},
	// 42 entries: 6 workspaces, 34 npm, a portal and a patch. The root's package.json
	// `resolutions` maps ipc-runtime to the portal, and the `ts` workspace's declaration,
	// `"@aztec-foundation/ipc-runtime": "@aztec-foundation/ipc-runtime"`, is not the portal's
	// descriptor with or without its `::locator=`. This table does not read `resolutions`, so the
	// portal is indirect. Yarn adds the typescript patch itself, and no workspace declares it.
	{dir: "yarn-berry-v8/aztec-wsdb-portal", source: yarnLockFile, entries: 36, spots: []realSpot{
		{"@aztec-foundation/ipc-runtime", "0.0.0-use.local", relationshipIndirect, "", kindLocal,
			"", ""},
		{"msgpackr", "1.11.13", relationshipDirectWorkspace, "", kindRemote, "", ""},
		{"typescript", "5.9.3", relationshipIndirect, "", "", "", ""},
	}},
	// 389 entries: the root workspace, 386 npm, a portal and a patch. The root declares the
	// portal as `portal:../viewer`, and its header adds Yarn's `::locator=`, which is removed to
	// match the declaration.
	{dir: "yarn-berry-v10/reveal-examples-portal", source: yarnLockFile, entries: 388,
		spots: []realSpot{
			{"@cognite/reveal", "0.0.0-use.local", relationshipDirectRoot, "", kindLocal, "", ""},
			{"@cognite/sdk", "10.22.0", relationshipDirectRoot, "", kindRemote, "", ""},
		}},
}

func TestRealLockfiles(t *testing.T) {
	checkRealFixtures(t, realLockfiles)
}

// checkRealFixtures parses each fixture and checks it lists the expected entries with no finding.
func checkRealFixtures(t *testing.T, fixtures []realFixture) {
	t.Helper()
	for _, fixture := range fixtures {
		t.Run(fixture.dir, func(t *testing.T) {
			file := filepath.Join("testdata", "real", filepath.FromSlash(fixture.dir),
				path.Base(fixture.source))
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			parsed := parseFile(fixture.source, data)
			if parsed.Unusable || len(parsed.Findings) != 0 {
				t.Fatalf("unusable = %v, findings = %+v, want none", parsed.Unusable, parsed.Findings)
			}
			if got := len(parsed.Value.Entries); got != fixture.entries {
				t.Errorf("entries = %d, want %d", got, fixture.entries)
			}
			for _, spot := range fixture.spots {
				checkRealSpot(t, parsed.Value.Entries, spot)
			}
			for _, name := range fixture.absent {
				for _, entry := range parsed.Value.Entries {
					if entry.Name == name {
						t.Errorf("%s is listed, want it absent", brief(entry))
					}
				}
			}
			if fixture.check != nil {
				fixture.check(t, parsed.Value)
			}
		})
	}
}

// checkRealSpot finds the entry with the spot's name, version and kind, and compares the rest.
func checkRealSpot(t *testing.T, entries []lockEntry, spot realSpot) {
	t.Helper()
	matches := func(want, got string) bool { return want == "*" || want == got }
	for _, entry := range entries {
		if entry.Name != spot.name || entry.Version != spot.version || entry.Kind != spot.kind {
			continue
		}
		if !matches(spot.relationship, entry.Relationship) ||
			!matches(spot.dependencyType, entry.DependencyType) || !matches(spot.host, entry.Host) ||
			!matches(spot.installScript, entry.InstallScript) {
			t.Errorf("entry %+v, want %+v", entry, spot)
		}
		return
	}
	t.Errorf("no entry %s@%s with kind %q", spot.name, spot.version, spot.kind)
}
