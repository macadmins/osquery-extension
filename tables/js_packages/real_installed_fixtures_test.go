package js_packages

import "testing"

// realInstallRecords are the install records of testdata/real.
var realInstallRecords = []realFixture{
	// 24 keys under node_modules, all from the registry. The hidden lockfile has no root entry, so
	// no relationship is reported.
	{dir: "npm-hidden-lockfile/triangle-covid", source: npmHiddenLockFile, entries: 24,
		spots: []realSpot{
			{"csv", "6.3.3", "", dependencyTypeProd, kindRemote, "registry.npmjs.org", installScriptNo},
			{"ts-node", "10.9.1", "", dependencyTypeDev, kindRemote, "registry.npmjs.org",
				installScriptNo},
		}},
	// 397 `packages` keys. Two are git tarballs keyed by repository and commit, each recording a
	// semantic version.
	{dir: "pnpm-virtual-store-lock/gnostr-hyp-6.0", source: pnpmInstalledLockFile, entries: 397,
		spots: []realSpot{
			{"autobase", "1.0.0-alpha.8", relationshipDirectRoot, dependencyTypeProd, kindRemote,
				"codeload.github.com", installScriptNo},
			{"crc-native", "1.0.4", relationshipIndirect, dependencyTypeOptional, kindRemote, "",
				installScriptYes},
		}},
	// The JSON form: 46 distinct `name@version` dependency paths in `skipped`.
	{dir: "pnpm-modules-yaml/ufo-json-form", source: pnpmModulesFile, entries: 0,
		check: realSkipped(46, "@esbuild/aix-ppc64\x000.21.5")},
	// The YAML form: 17 `/name/version` dependency paths in `skipped`.
	{dir: "pnpm-modules-yaml/park-brown-book-yaml-layout5", source: pnpmModulesFile, entries: 0,
		check: realSkipped(17, "fsevents\x002.3.2", "esbuild-windows-arm64\x000.13.15")},
	// Yarn 3.0.2 writes the state as an object literal with trailing commas. 446 distinct
	// references: 3 workspaces, 440 npm and 3 patches of npm references. Every workspace declares
	// the typescript patch, which is remote, as the registry reference it patches. Each patch is a
	// builtin compat patch, which Yarn 3 marks optional with a leading `~`, so whether it applied
	// is unknown.
	{dir: "yarn-pnp-3.0-3.1/vue-fuse", source: pnpScriptFile, entries: 443, spots: []realSpot{
		{"vue", "3.2.20", relationshipDirectRoot, "", kindRemote, "", ""},
		{"@babel/code-frame", "7.12.11", relationshipIndirect, "", kindRemote, "", ""},
	}, unknown: 3, unknownSpots: []realSpot{
		{"typescript", "4.4.3", relationshipDirectRoot, "", kindRemote, "", ""},
	}},
	// Yarn 3.3.1 writes the state as a JSON.parse string literal. 274 distinct references: 3
	// workspaces, 269 npm and 2 patches of npm references.
	{dir: "yarn-pnp-3.2-3.6/toss-standard-workspace", source: pnpScriptFile, entries: 271,
		spots: []realSpot{
			{"eslint", "8.33.0", relationshipDirectRoot, "", kindRemote, "", ""},
		}, unknown: 2, unknownSpots: []realSpot{
			{"typescript", "4.9.5", relationshipDirectRoot, "", kindRemote, "", ""},
			{"fsevents", "2.3.2", relationshipIndirect, "", kindRemote, "", ""},
		}},
	// Yarn 4.0.2 writes the state in RAW_RUNTIME_STATE. 832 distinct references: 11 workspaces,
	// 817 npm, 2 patches of npm references and 2 https tarballs, which record no semantic version
	// in the reference and are skipped without a count.
	{dir: "yarn-pnp-4.x/rainbow-bridge-client", source: pnpScriptFile, entries: 819,
		spots: []realSpot{
			{"@types/bn.js", "5.1.0", relationshipDirectWorkspace, "", kindRemote, "", ""},
			{"@types/bn.js", "4.11.6", relationshipIndirect, "", kindRemote, "", ""},
		}, unknown: 2, unknownSpots: []realSpot{
			{"typescript", "4.7.4", relationshipDirectRoot, "", kindRemote, "", ""},
		}},
	// The root workspace and two `file:` references, which record no semantic version and are
	// skipped without a count.
	{dir: "yarn-pnp-data-json/tsograph-yarn-generated", source: pnpDataFile, entries: 0,
		absent: []string{"@fixture/client", "@fixture/provider"}},
}

func TestRealInstallRecords(t *testing.T) {
	checkRealFixtures(t, realInstallRecords)
}

// realSkipped checks that a .modules.yaml lists count skipped packages, pairs among them.
func realSkipped(count int, pairs ...string) func(*testing.T, parseResult) {
	return func(t *testing.T, result parseResult) {
		t.Helper()
		if len(result.Skipped) != count {
			t.Errorf("skipped = %d, want %d", len(result.Skipped), count)
		}
		for _, pair := range pairs {
			if !result.Skipped[pair] {
				t.Errorf("skipped is missing %q", pair)
			}
		}
	}
}
