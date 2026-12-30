package js_packages

import (
	"os"
	"path"
	"path/filepath"
	"reflect"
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
	// patched counts the rows with patched = 1, and patchedSpots are among them. unknown counts the
	// rows with patched NULL, and unknownSpots are among them. spots are rows with patched = 0, and
	// every other row has 0 too.
	patched      int
	patchedSpots []realSpot
	unknown      int
	unknownSpots []realSpot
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
		{"@solidjs/signals", "2.0.3", relationshipIndirect, "", kindRemote, "", ""},
	}, patched: 1, patchedSpots: []realSpot{
		{"@mdream/js", "2.2.0", relationshipDirectWorkspace, dependencyTypeProd, kindRemote, "", ""},
	}},
	// 18 records: 5 are workspace members. `packages/ui` requires react as a peer with the range
	// `catalog:`, and `apps/web` declares it in dependencies. happy-dom is declared through the
	// catalog named `testing`.
	{dir: "bun-v2/bun-companion-catalog-peer", source: bunLockFile, entries: 13, spots: []realSpot{
		{"react", "19.3.1", relationshipDirectWorkspace, dependencyTypeProd, kindRemote, "", ""},
		{"happy-dom", "20.14.6", relationshipDirectWorkspace, dependencyTypeDev, kindRemote, "", ""},
		{"scheduler", "0.28.0", relationshipIndirect, "", kindRemote, "", ""},
	}, absent: []string{"@playground/ui"}},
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
	// 447 keys under node_modules, all from the registry. The root's packageExtensions adds
	// oxc-transform-react to @vitejs/plugin-react's peerDependencies, which npm 12 records in
	// `packageExtensionsApplied` and the root's `packageExtensionsHash`, so it writes version 4.
	{dir: "npm-lock-v4/jvdx-package-extensions", source: packageLockFile, entries: 447,
		spots: []realSpot{
			{"@vitejs/plugin-react", "6.3.0", relationshipDirectRoot, dependencyTypeDev, kindRemote,
				"registry.npmjs.org", installScriptNo},
			{"oxc-transform-react", "0.158.0", relationshipDirectRoot, dependencyTypeDev, kindRemote,
				"registry.npmjs.org", installScriptNo},
		}},
	// 226 keys under node_modules, all from the registry, and 2 repeat the name, version and
	// integrity of another under a nested key, and merge. vscode-languageclient has a `patched`
	// record from the root's patchedDependencies, so npm 12 writes version 4, and keeps the
	// registry tarball's location and integrity. npm 11 installs from that file without the
	// patch, so a regular lockfile's record reads patched NULL.
	{dir: "npm-lock-v4/merman-patched-dependencies", source: packageLockFile, entries: 224,
		unknown: 1, unknownSpots: []realSpot{
			{"vscode-languageclient", "11.0.0", relationshipDirectRoot, dependencyTypeProd, kindRemote,
				"registry.npmjs.org", installScriptNo},
		}},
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
	// 8 `packages` keys, two of them versions of vscode-jsonrpc. `dependencies` and
	// `devDependencies` come before `lockfileVersion`.
	{dir: "pnpm-5.1/semantic-token-provider-sorted-keys", source: pnpmLockFile, entries: 8,
		spots: []realSpot{
			{"vscode-jsonrpc", "5.0.1", relationshipDirectRoot, dependencyTypeProd, kindRemote, "",
				installScriptNo},
			{"vscode-jsonrpc", "6.0.0-next.4", relationshipIndirect, dependencyTypeProd, kindRemote, "",
				installScriptNo},
			{"@types/node", "14.0.27", relationshipDirectRoot, dependencyTypeDev, kindRemote, "",
				installScriptNo},
		}},
	// 2 `packages` keys, with `dependencies` before `lockfileVersion`.
	{dir: "pnpm-5.2/intermatic-sorted-keys", source: pnpmLockFile, entries: 2, spots: []realSpot{
		{"intertype", "7.6.7", relationshipDirectRoot, dependencyTypeProd, kindRemote, "",
			installScriptNo},
		{"multimix", "5.0.0", relationshipIndirect, dependencyTypeProd, kindRemote, "",
			installScriptNo},
	}},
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
	// 8 `packages` keys.
	{dir: "pnpm-6.1/theme-provider", source: pnpmLockFile, entries: 8, spots: []realSpot{
		{"react", "18.2.0", relationshipDirectRoot, dependencyTypeProd, kindRemote, "",
			installScriptNo},
		{"typescript", "5.1.3", relationshipDirectRoot, dependencyTypeDev, kindRemote, "",
			installScriptNo},
		{"csstype", "3.1.2", relationshipIndirect, dependencyTypeDev, kindRemote, "",
			installScriptNo},
	}},
	// 72 `packages` keys. Five are codeload.github.com tarballs keyed by URL, each recording a
	// semantic version, and two of them are both mw-rando 1.0.0 from different commits.
	// One record, the Node.js runtime `devEngines.runtime` pins, with 11 platform variants.
	{dir: "pnpm-9.0/ai-prompts-node-runtime", source: pnpmLockFile, entries: 1, spots: []realSpot{
		{"node", "24.15.0", relationshipDirectRoot, dependencyTypeDev, kindRemote, "", ""},
	}},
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
	// 75 entries, all from the registry. Yarn writes `name webpack-sources3` in the entry that the
	// alias webpack-sources3 and webpack-sources share, and no `name` in the one that only the alias
	// schema-utils3 names. Each row has the name of the package the alias resolves to.
	{dir: "yarn-classic-v1/nextjs-bundles-shared-alias", source: yarnLockFile, entries: 75,
		spots: []realSpot{
			{"webpack-sources", "3.2.0", "", "", kindRemote, "registry.yarnpkg.com", ""},
			{"schema-utils", "3.0.0", "", "", kindRemote, "registry.yarnpkg.com", ""},
			{"schema-utils", "3.1.1", "", "", kindRemote, "registry.yarnpkg.com", ""},
		}, absent: []string{"webpack-sources3", "schema-utils3"}},
	// 117 entries, all from the registry, in the form npm 7.0.0 to 9.0.0 write, with every
	// descriptor, key and value quoted.
	{dir: "yarn-classic-v1/github-user-search-written-by-npm", source: yarnLockFile, entries: 117,
		spots: []realSpot{
			{"@types/react", "18.0.28", "", "", kindRemote, "registry.npmjs.org", ""},
			{"axios", "1.3.3", "", "", kindRemote, "registry.npmjs.org", ""},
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
	// portal is indirect. Yarn adds the typescript patch itself, its builtin compat patch, and no
	// workspace declares it. The patch is of the registry locator, so it is remote, and it is
	// optional, so whether it applied is unknown.
	{dir: "yarn-berry-v8/aztec-wsdb-portal", source: yarnLockFile, entries: 36, spots: []realSpot{
		{"@aztec-foundation/ipc-runtime", "0.0.0-use.local", relationshipIndirect, "", kindLocal,
			"", ""},
		{"msgpackr", "1.11.13", relationshipDirectWorkspace, "", kindRemote, "", ""},
	}, unknown: 1, unknownSpots: []realSpot{
		{"typescript", "5.9.3", relationshipIndirect, "", kindRemote, "", ""},
	}},
	// 389 entries: the root workspace, 386 npm, a portal and a patch. The root declares the
	// portal as `portal:../viewer`, and its header adds Yarn's `::locator=`, which is removed to
	// match the declaration.
	{dir: "yarn-berry-v10/reveal-examples-portal", source: yarnLockFile, entries: 388,
		spots: []realSpot{
			{"@cognite/reveal", "0.0.0-use.local", relationshipDirectRoot, "", kindLocal, "", ""},
			{"@cognite/sdk", "10.22.0", relationshipDirectRoot, "", kindRemote, "", ""},
		}, unknown: 1, unknownSpots: []realSpot{
			{"typescript", "6.0.3", "*", "", kindRemote, "", ""},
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
			patched, unknown := 0, 0
			for _, entry := range parsed.Value.Entries {
				switch entry.Patched {
				case patchedYes:
					patched++
				case "":
					unknown++
				case patchedNo:
				default:
					t.Errorf("%s: patched = %q, want 1, 0 or NULL", brief(entry), entry.Patched)
				}
			}
			if patched != fixture.patched || unknown != fixture.unknown {
				t.Errorf("patched rows = %d and NULL rows = %d, want %d and %d", patched, unknown,
					fixture.patched, fixture.unknown)
			}
			for _, spot := range fixture.spots {
				checkRealSpot(t, parsed.Value.Entries, spot, patchedNo)
			}
			for _, spot := range fixture.patchedSpots {
				checkRealSpot(t, parsed.Value.Entries, spot, patchedYes)
			}
			for _, spot := range fixture.unknownSpots {
				checkRealSpot(t, parsed.Value.Entries, spot, "")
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

// checkRealSpot finds the entry with the spot's name, version, kind and patched, and compares the
// rest.
func checkRealSpot(t *testing.T, entries []lockEntry, spot realSpot, patched string) {
	t.Helper()
	matches := func(want, got string) bool { return want == "*" || want == got }
	for _, entry := range entries {
		if entry.Name != spot.name || entry.Version != spot.version || entry.Kind != spot.kind ||
			entry.Patched != patched {
			continue
		}
		if !matches(spot.relationship, entry.Relationship) ||
			!matches(spot.dependencyType, entry.DependencyType) || !matches(spot.host, entry.Host) ||
			!matches(spot.installScript, entry.InstallScript) {
			t.Errorf("entry %+v, want %+v", entry, spot)
		}
		return
	}
	t.Errorf("no entry %s@%s with kind %q and patched %q", spot.name, spot.version, spot.kind,
		patched)
}

// TestRealManifests: each real package.json lists the package manager it pins for Corepack, at the
// version without its hash, with the hash recorded and not reported, and a name Corepack does not
// support is dropped and counted.
func TestRealManifests(t *testing.T) {
	for dir, want := range map[string]struct {
		entries []string
		dropped int
	}{
		"found-yarn-hash": {[]string{"yarn@4.10.3 direct_root/package_manager remote - +"}, 0},
		"prettier-sort-imports-pnpm-hash": {
			[]string{"pnpm@9.5.0 direct_root/package_manager remote - +"}, 0},
		"solidjs-bun": {nil, 1},
	} {
		t.Run(dir, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "real", "package-json", dir, manifestFile))
			if err != nil {
				t.Fatal(err)
			}
			result := parseManifest(data)
			if got := briefs(result); result.Malformed || result.DroppedValues != 0 ||
				result.Dropped != want.dropped || !reflect.DeepEqual(got, want.entries) {
				t.Errorf("entries = %q, dropped %d, values dropped %d, want %q and %d dropped", got,
					result.Dropped, result.DroppedValues, want.entries, want.dropped)
			}
		})
	}
}
