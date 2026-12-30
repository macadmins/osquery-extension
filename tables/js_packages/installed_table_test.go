package js_packages

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// withoutPortal removes the portal entry, which records no version and is skipped, so a fixture
// lists only registry packages.
func withoutPortal(record string) string {
	if cut := strings.Index(record, "\n\"local-pkg@portal:"); cut >= 0 {
		return record[:cut+1]
	}
	return strings.Replace(record, `,
    ["local-pkg", [["portal:../local-pkg::locator=app%40workspace%3A.", {"packageLocation": "../local-pkg/", "packageDependencies": [["local-pkg", "portal:../local-pkg::locator=app%40workspace%3A."]], "linkType": "SOFT"}]]]`, "", 1)
}

// TestInstalledRowsAreReportedBesideLockfileRows: each install record is read at its fixed path
// below the project root, and its rows have source = 'installed' and the record as source_file,
// beside the lockfile's rows with source = 'lockfile'.
func TestInstalledRowsAreReportedBesideLockfileRows(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile:       minimalLock("lodash", "4.17.21"),
		npmHiddenLockFile:     minimalLockHidden("lodash", "4.17.20"),
		pnpmInstalledLockFile: "lockfileVersion: '9.0'\n\npackages:\n\n  from-pnpm@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		pnpmModulesFile:       `{"layoutVersion": 5, "skipped": []}`,
		yarnStateFile:         withoutPortal(yarnState),
		pnpScriptFile:         yarn4Script(withoutPortal(pnpStateJSON), "\n"),
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Fatalf("warnings = %v", got)
	}
	bySource := map[string][]map[string]string{}
	for _, r := range rows {
		bySource[r["source_file"]] = append(bySource[r["source_file"]], r)
		want := sourceInstalled
		if r["source_file"] == packageLockFile {
			want = sourceLockfile
		}
		if r["source"] != want || r["scan_complete"] != "1" {
			t.Errorf("row = %v, want source %s and complete", r, want)
		}
	}
	for file, count := range map[string]int{packageLockFile: 1, npmHiddenLockFile: 1, pnpmInstalledLockFile: 1,
		yarnStateFile: 5, pnpScriptFile: 5} {
		if len(bySource[file]) != count {
			t.Errorf("%s: %d rows, want %d", file, len(bySource[file]), count)
		}
	}
	if len(bySource[npmHiddenLockFile]) == 0 {
		t.Fatal("no row from the hidden lockfile")
	}
	hidden := bySource[npmHiddenLockFile][0]
	for column, want := range map[string]string{"package_name": "lodash", "version": "4.17.20", "relationship": "",
		"dependency_type": "prod", "lockfile_version": "3", "resolved_host": "registry.npmjs.org",
		"has_install_script": "0", "integrity": integrityA} {
		if hidden[column] != want {
			t.Errorf("hidden lockfile %s = %q, want %q", column, hidden[column], want)
		}
	}
	for _, r := range bySource[yarnStateFile] {
		if r["lockfile_version"] != "1" || r["integrity_recorded"] != "0" || r["relationship"] != "" ||
			r["has_install_script"] != "" {
			t.Errorf(".yarn-state.yml row = %v", r)
		}
	}
	for _, r := range bySource[pnpScriptFile] {
		if r["lockfile_version"] != "" || r["relationship"] == "" || r["dependency_type"] != "" {
			t.Errorf(".pnp.cjs row = %v", r)
		}
	}
}

// minimalLockHidden is a node_modules/.package-lock.json with one package.
func minimalLockHidden(name, version string) string {
	return `{"lockfileVersion": 3, "packages": {"node_modules/` + name + `": {"version": "` + version +
		`", "resolved": "https://registry.npmjs.org/` + name + `/-/` + name + `-` + version + `.tgz", "integrity": "` +
		integrityA + `"}}}`
}

// TestAnInstallRecordFindingLeavesTheLockfileRowsComplete: a malformed or unsupported install
// record is a diagnostic row about it, and the lockfile's rows stay complete, because
// scan_complete describes each row's own file. A record that drops an entry marks its own rows.
func TestAnInstallRecordFindingLeavesTheLockfileRowsComplete(t *testing.T) {
	for _, testCase := range []struct {
		file, content string
		code          warnCode
		ownRows       int
	}{
		{yarnStateFile, "__metadata:\n", warnLockfileMalformed, 0},
		{yarnStateFile, "not yarn state\n", warnLockfileFormUnmodeled, 0},
		{yarnStateFile, "__metadata:\n  version: 7\n", warnLockfileUnsupported, 0},
		{npmHiddenLockFile, `{"lockfileVersion": 1, "packages": {}}`, warnLockfileUnsupported, 0},
		{pnpmInstalledLockFile, "packages:\n", warnLockfileMalformed, 0},
		{pnpScriptFile, "module.exports = {};\n", warnLockfileMalformed, 0},
		{pnpDataFile, "{", warnLockfileMalformed, 0},
		{pnpDataFile, `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [[null, [[null, {"packageLocation": "./", "packageDependencies": []}]]],
		  ["bad name", [["npm:1.0.0", {"packageLocation": "./"}]]], ["ok", [["npm:1.0.0", {"packageLocation": "./"}]]]]}`, warnEntriesDropped, 1},
	} {
		home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("good", "1.0.0"),
			testCase.file: testCase.content})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := warnings(rows)
		if len(got) != 1 || !strings.HasPrefix(got[0], testCase.file+": "+warnSentences[testCase.code]) {
			t.Errorf("%s: warnings = %v, want one %s", testCase.file, got, testCase.code)
		}
		own, lockfileRows := 0, 0
		for _, r := range rows {
			switch r["source_file"] {
			case packageLockFile:
				lockfileRows++
				if r["package_name"] != "good" || r["version"] != "1.0.0" || r["scan_complete"] != "1" {
					t.Errorf("%s: lockfile row = %v, want good@1.0.0 complete", testCase.file, r)
				}
			case testCase.file:
				own++
				if r["scan_complete"] != "0" {
					t.Errorf("%s: a row of the record with a finding is complete: %v", testCase.file, r)
				}
			}
		}
		if own != testCase.ownRows {
			t.Errorf("%s: %d rows of its own, want %d", testCase.file, own, testCase.ownRows)
		}
		if lockfileRows != 1 {
			t.Errorf("%s: %d lockfile rows, want one", testCase.file, lockfileRows)
		}
	}
}

// TestThePnpScriptsEmbeddedStateIsPreferred: rows come from the Plug'n'Play file Yarn's runtime
// reads. A .pnp.cjs that embeds a state lists its rows and .pnp.data.json beside it lists none,
// even when the embedded state has no packages. A split .pnp.cjs, or none, leaves the rows to
// .pnp.data.json. A malformed .pnp.data.json beside an embedding .pnp.cjs still has its warning.
func TestThePnpScriptsEmbeddedStateIsPreferred(t *testing.T) {
	data := withoutPortal(pnpStateJSON)
	other := `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [["other", [["npm:9.9.9", {"packageLocation": "./", "packageDependencies": []}]]]]}`
	empty := `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": []}`
	for name, testCase := range map[string]struct {
		files    map[string]string
		count    int
		from     string
		warnings int
	}{
		"split":                    {map[string]string{pnpDataFile: data, pnpScriptFile: pnpSplitScript}, 5, pnpDataFile, 0},
		"no script":                {map[string]string{pnpDataFile: data}, 5, pnpDataFile, 0},
		"embedded":                 {map[string]string{pnpDataFile: data, pnpScriptFile: yarn4Script(other, "\n")}, 1, pnpScriptFile, 0},
		"embedded with no package": {map[string]string{pnpDataFile: data, pnpScriptFile: yarn4Script(empty, "\n")}, 0, "", 0},
		"embedded, malformed data": {map[string]string{pnpDataFile: "{", pnpScriptFile: yarn4Script(other, "\n")}, 1, pnpScriptFile, 1},
	} {
		home, _ := projectWith(t, testCase.files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got, found := packages(rows), warnings(rows)
		if len(got) != testCase.count || len(found) != testCase.warnings {
			t.Errorf("%s: packages = %v, warnings %v", name, got, found)
		}
		for _, line := range got {
			if !strings.HasSuffix(line, " "+testCase.from) {
				t.Errorf("%s: %q is not from %s", name, line, testCase.from)
			}
		}
		for _, warning := range found {
			if !strings.HasPrefix(warning, pnpDataFile+": "+warnSentences[warnLockfileMalformed]) {
				t.Errorf("%s: warning %q, want .pnp.data.json malformed", name, warning)
			}
		}
	}
}

// TestPnpmSkippedPackagesAreNotInstalledRows: a package pnpm skipped, which .modules.yaml lists
// and lock.yaml still has, is not an installed row. Without a usable .modules.yaml the pnpm rows
// are incomplete and a warning about lock.yaml says why, while the lockfile's rows stay complete.
func TestPnpmSkippedPackagesAreNotInstalledRows(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\npackages:\n\n  fsevents@2.3.3:\n    resolution: {integrity: " + integrityA +
		"}\n    os: [darwin]\n\n  '@scope/peer@1.0.0(react@18.2.0)':\n    resolution: {integrity: " + integrityB +
		"}\n\n  kept@1.0.0:\n    resolution: {integrity: " + integrityC + "}\n"
	unread := pnpmInstalledLockFile + ": " + warnSentences[warnPnpmModulesUnread]
	for name, testCase := range map[string]struct {
		modules  *string
		packages []string
		warnings []string
		complete string
	}{
		"skipped packages filtered": {modules: ptr(`{"skipped": ["fsevents@2.3.3", "@scope/peer@1.0.0(react@18.2.0)"]}`),
			packages: []string{"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile}, complete: "1"},
		"missing .modules.yaml": {packages: []string{"@scope/peer@1.0.0 " + pnpmInstalledLockFile,
			"fsevents@2.3.3 " + pnpmInstalledLockFile, "good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread}, complete: "0"},
		// pnpm's `new Set(modules?.skipped ?? [])` throws for a number and takes null.
		"malformed .modules.yaml": {modules: ptr(`{"skipped": 1}`),
			packages: []string{"@scope/peer@1.0.0 " + pnpmInstalledLockFile, "fsevents@2.3.3 " + pnpmInstalledLockFile,
				"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread, pnpmModulesFile + ": " + warnSentences[warnLockfileMalformed]}, complete: "0"},
		"null skipped in .modules.yaml": {modules: ptr(`{"layoutVersion": 5, "skipped": null}`),
			packages: []string{"@scope/peer@1.0.0 " + pnpmInstalledLockFile, "fsevents@2.3.3 " + pnpmInstalledLockFile,
				"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread, pnpmModulesFile + ": " + warnSentences[warnLockfileFormUnmodeled]}, complete: "0"},
		// js-yaml refuses a repeated key, which a JSON decoder takes, so the skipped list is not
		// read and the pnpm rows are incomplete.
		"repeated key in a JSON .modules.yaml": {
			modules: ptr(`{"layoutVersion": 5, "skipped": ["fsevents@2.3.3", "@scope/peer@1.0.0(react@18.2.0)"], "skipped": []}`),
			packages: []string{"@scope/peer@1.0.0 " + pnpmInstalledLockFile, "fsevents@2.3.3 " + pnpmInstalledLockFile,
				"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread, pnpmModulesFile + ": " + warnSentences[warnLockfileFormUnmodeled]}, complete: "0"},
		// A YAML flow mapping that is not JSON, which js-yaml reads, is not modeled.
		"flow mapping .modules.yaml": {modules: ptr(`{layoutVersion: 5, skipped: ["fsevents@2.3.3"]}`),
			packages: []string{"@scope/peer@1.0.0 " + pnpmInstalledLockFile, "fsevents@2.3.3 " + pnpmInstalledLockFile,
				"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread, pnpmModulesFile + ": " + warnSentences[warnLockfileFormUnmodeled]}, complete: "0"},
		// A comment after an item is cut off, so the item is still read, and the pnpm rows are
		// incomplete because pnpm may have read the file otherwise.
		"commented .modules.yaml": {modules: ptr("layoutVersion: 5\nskipped:\n  - fsevents@2.3.3 # os\n" +
			"  - '@scope/peer@1.0.0(react@18.2.0)'\n"),
			packages: []string{"good@1.0.0 " + packageLockFile, "kept@1.0.0 " + pnpmInstalledLockFile},
			warnings: []string{unread, pnpmModulesFile + ": " + warnSentences[warnCommentUnchecked]}, complete: "0"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{packageLockFile: minimalLock("good", "1.0.0"), pnpmInstalledLockFile: lock}
			if testCase.modules != nil {
				files[pnpmModulesFile] = *testCase.modules
			}
			home, _ := projectWith(t, files)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if got := packages(rows); !reflect.DeepEqual(got, testCase.packages) {
				t.Errorf("packages = %v, want %v", got, testCase.packages)
			}
			got := warnings(rows)
			if len(got) != len(testCase.warnings) {
				t.Fatalf("warnings = %v, want %v", got, testCase.warnings)
			}
			for index, prefix := range testCase.warnings {
				if !strings.HasPrefix(got[index], prefix) {
					t.Errorf("warning %q, want %q", got[index], prefix)
				}
			}
			for _, r := range rows {
				switch {
				case r["warning"] != "" && r["scan_complete"] != "0":
					t.Errorf("a warning row is complete: %v", r)
				case r["source_file"] == packageLockFile && r["scan_complete"] != "1":
					t.Errorf("a lockfile row is incomplete: %v", r)
				case r["source_file"] == pnpmInstalledLockFile && r["scan_complete"] != testCase.complete:
					t.Errorf("a pnpm row has scan_complete %s, want %s: %v", r["scan_complete"], testCase.complete, r)
				}
			}
		})
	}
}

// TestPnpmSkippedLocalTarballIsNotAnInstalledRow: pnpm 11.25 skipped a Linux-only optional local
// tarball, which lock.yaml keys as `review-linux-only@file:../review-linux-only.tgz` with version
// 1.0.0 and .modules.yaml names by that key, so it is matched by its key and not listed. A skipped
// path with a peer suffix equals no key, so it hides no package.
func TestPnpmSkippedLocalTarballIsNotAnInstalledRow(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  review-linux-only@file:../review-linux-only.tgz:\n" +
		"    resolution: {integrity: " + integrityA + ", tarball: file:../review-linux-only.tgz}\n" +
		"    version: 1.0.0\n    os: [linux]\n\n" +
		"  peered@file:../peered.tgz:\n    resolution: {tarball: file:../peered.tgz}\n    version: 2.0.0\n\n" +
		"  other@file:../other.tgz:\n    resolution: {tarball: file:../other.tgz}\n    version: 1.0.0\n"
	modules := `{"skipped": ["review-linux-only@file:../review-linux-only.tgz", "peered@file:../peered.tgz(react@18.2.0)"]}`
	home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: lock, pnpmModulesFile: modules})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"other@1.0.0 " + pnpmInstalledLockFile,
		"peered@2.0.0 " + pnpmInstalledLockFile}) {
		t.Errorf("packages = %v, want other and peered", got)
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v", got)
	}
}

// TestPnpmSkippedPathHidesOnlyItsOwnCopy: a skipped path is matched with lock.yaml's entry of the
// same key, so a skipped registry copy does not hide a tarball copy at the same version, and a
// skipped named-registry copy does not hide the default registry's. A skipped path that no key
// equals, such as pnpm 5's `/baz/2.0.0` beside a 9.0 key, hides no entry that has a key.
func TestPnpmSkippedPathHidesOnlyItsOwnCopy(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  fsevents@2.3.3:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  fsevents@https://example.com/fsevents-2.3.3.tgz:\n" +
		"    resolution: {tarball: https://example.com/fsevents-2.3.3.tgz}\n    version: 2.3.3\n\n" +
		"  bar@work:1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
		"  bar@1.0.0:\n    resolution: {integrity: " + integrityC + "}\n\n" +
		"  baz@2.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	modules := `{"skipped": ["fsevents@2.3.3", "bar@work:1.0.0", "/baz/2.0.0"]}`
	home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: lock, pnpmModulesFile: modules})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"bar@1.0.0 " + pnpmInstalledLockFile, "baz@2.0.0 " + pnpmInstalledLockFile,
		"fsevents@2.3.3 " + pnpmInstalledLockFile}
	if got := packages(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	for _, r := range rows {
		if r["package_name"] == "fsevents" && r["resolved_host"] != "example.com" {
			t.Errorf("the listed fsevents is not the tarball copy: %v", r)
		}
	}
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v", got)
	}
}

// TestPnpmUnmatchedSkippedPathHidesNoKeyedEntry: a skipped path that no lock.yaml key equals
// hides no entry that has a key, because pnpm writes each skipped snapshot's full dependency path,
// so a stale or hand-edited path does not hide a package pnpm installed: a base path beside two
// peer snapshots, a named-registry path beside a registry and a `file:` copy, and a 6.0 peer path
// whose base is a listed key.
func TestPnpmUnmatchedSkippedPathHidesNoKeyedEntry(t *testing.T) {
	for name, testCase := range map[string]struct{ lock, modules string }{
		"peer snapshots": {"lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n\nsnapshots:\n\n  foo@1.0.0(react@18.2.0): {}\n\n  foo@1.0.0(vue@3.0.0): {}\n",
			`{"skipped": ["foo@1.0.0"]}`},
		"named registry": {"lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n\n  foo@file:../foo:\n    resolution: {directory: ../foo, type: directory}\n    version: 1.0.0\n",
			`{"skipped": ["foo@work:1.0.0"]}`},
		"6.0 peer path": {"lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0(react@18.2.0):\n    resolution: {integrity: " +
			integrityA + "}\n    dev: false\n", `{"skipped": ["/foo/1.0.0(vue@3.0.0)"]}`},
	} {
		home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: testCase.lock, pnpmModulesFile: testCase.modules})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) == 0 {
			t.Errorf("%s: packages = %v, want foo listed", name, got)
		}
		// Each copy of foo@1.0.0 is a row, so a hidden registry copy is seen beside the local one.
		want := []string{"remote"}
		if name == "named registry" {
			want = []string{"local", "remote"}
		}
		var kinds []string
		for _, r := range rows {
			if r["package_name"] == "foo" && r["version"] == "1.0.0" {
				kinds = append(kinds, r["resolved_kind"])
			}
		}
		sort.Strings(kinds)
		if !reflect.DeepEqual(kinds, want) {
			t.Errorf("%s: copies of foo@1.0.0 by resolved_kind = %v, want %v", name, kinds, want)
		}
	}
}

func ptr(text string) *string { return &text }

// TestAYarnPortalLeavesTheStateComplete: a portal in .yarn-state.yml, which records no semantic
// version, is skipped without a warning, and the registry packages' rows are complete.
func TestAYarnPortalLeavesTheStateComplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{yarnStateFile: "__metadata:\n  version: 1\n\n" +
		"\"lodash@npm:4.17.21\":\n  locations:\n    - \"node_modules/lodash\"\n\n" +
		"\"local-pkg@portal:../local-pkg::locator=app%40workspace%3A.\":\n  locations:\n    - \"node_modules/local-pkg\"\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
	if got := packages(rows); !reflect.DeepEqual(got, []string{"lodash@4.17.21 " + yarnStateFile}) {
		t.Errorf("packages = %v", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a registry row is incomplete: %v", r)
		}
	}
}

// TestACloudHeldInstallRecordBesideALocalLockfileIsAFinding: an install record whose content a
// cloud storage provider stores is one warning about that file, and the lockfile's packages are listed complete.
func TestACloudHeldInstallRecordBesideALocalLockfileIsAFinding(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21"),
		npmHiddenLockFile: minimalLockHidden("lodash", "4.17.21")})
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return filepath.Base(file.Name()) == filepath.Base(npmHiddenLockFile), nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"lodash@4.17.21 " + packageLockFile}) {
		t.Errorf("packages = %v, want the lockfile's lodash", got)
	}
	if got := warnings(rows); !reflect.DeepEqual(got,
		[]string{npmHiddenLockFile + ": " + warnSentences[projectscan.WarnSourceCloudPlaceholder]}) {
		t.Errorf("warnings = %v, want one about the cloud-held install record", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("the lockfile's row is incomplete: %v", r)
		}
	}
}

// filesBelow records the files below dir, and returns a function that gives the path of an open file
// that is one of them, or "". It matches by identity, because os.Root on Windows names a file it
// opens by its last component.
func filesBelow(t *testing.T, dir string) func(file *os.File) string {
	t.Helper()
	files := map[string]os.FileInfo{}
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			files[path], err = entry.Info()
		}
		return err
	})
	return func(file *os.File) string {
		opened, err := file.Stat()
		if err != nil {
			t.Error(err)
			return ""
		}
		for path, info := range files {
			if os.SameFile(opened, info) {
				return path
			}
		}
		return ""
	}
}

// TestInstallRecordsOnAnotherFilesystemAreNotRead: a node_modules or .pnpm directory that is a
// mount on a network or userspace filesystem the home is not on is probed once, nothing below it
// is opened, and each install record below it is one finding. The project's other files are read,
// and the lockfile's rows stay complete.
func TestInstallRecordsOnAnotherFilesystemAreNotRead(t *testing.T) {
	below := []string{npmHiddenLockFile, pnpmInstalledLockFile, yarnStateFile, pnpmModulesFile}
	pnpmLock := "lockfileVersion: '9.0'\n\npackages:\n\n  c@3.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n\nsnapshots:\n\n  c@3.0.0: {}\n"
	for name, testCase := range map[string]struct {
		mount    string
		storage  error
		reason   string
		warned   []string
		packages []string
	}{
		"node_modules on a network mount": {"node_modules", fsscan.ErrNetworkFilesystem, "network_filesystem",
			below, []string{"a@1.0.0 " + packageLockFile}},
		"node_modules on a userspace mount": {"node_modules", fsscan.ErrUserspaceFilesystem,
			"userspace_filesystem", below, []string{"a@1.0.0 " + packageLockFile}},
		".pnpm on a network mount": {"node_modules/.pnpm", fsscan.ErrNetworkFilesystem, "network_filesystem",
			[]string{pnpmInstalledLockFile}, []string{"a@1.0.0 " + packageLockFile, "b@2.0.0 " + npmHiddenLockFile}},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0"),
				npmHiddenLockFile: minimalLockHidden("b", "2.0.0"), pnpmInstalledLockFile: pnpmLock,
				pnpmModulesFile: `{"skipped": []}`})
			mount := filepath.Join("web", filepath.FromSlash(testCase.mount))
			saved := seams
			t.Cleanup(func() { seams = saved })
			probes := map[string]int{}
			seams.ProbeProject = func(base, rel string) error {
				probes[rel]++
				if rel == mount {
					return testCase.storage
				}
				return saved.ProbeProject(base, rel)
			}
			// The placeholder check runs on each file a read opens, so it sees every one.
			onMount := filesBelow(t, filepath.Join(home, mount))
			seams.CloudPlaceholder = func(file *os.File) (bool, error) {
				if path := onMount(file); path != "" {
					t.Errorf("%s was opened on the mount", path)
				}
				return false, nil
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if got := packages(rows); !reflect.DeepEqual(got, testCase.packages) {
				t.Errorf("packages = %v, want %v", got, testCase.packages)
			}
			got := warnings(rows)
			if len(got) != len(testCase.warned) {
				t.Fatalf("warnings = %v, want one about each of %v", got, testCase.warned)
			}
			for index, file := range testCase.warned {
				want := file + ": " + warnSentences[projectscan.WarnSourceDirElsewhere] + " [reason=" + testCase.reason + "]"
				if got[index] != want {
					t.Errorf("warning %q, want %q", got[index], want)
				}
			}
			for _, r := range rows {
				if r["package_name"] != "" && r["scan_complete"] != "1" {
					t.Errorf("a file on the home's storage has an incomplete row: %v", r)
				}
			}
			if probes[mount] != 1 {
				t.Errorf("the mount was probed %d times, want once", probes[mount])
			}
			if testCase.mount == "node_modules" && probes[filepath.Join(mount, ".pnpm")] != 0 {
				t.Error("a directory below the mount was probed")
			}
		})
	}
}

// TestInstallRecordsOnTheHomesFilesystemAreRead: with the home, the project and node_modules all on
// a network filesystem, the install record is read, as the project's lockfile is.
func TestInstallRecordsOnTheHomesFilesystemAreRead(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0"),
		npmHiddenLockFile: minimalLockHidden("a", "1.0.0")})
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.ProbeProject = func(base, rel string) error {
		if err := saved.ProbeProject(base, rel); err != nil {
			return err
		}
		return fsscan.ErrNetworkFilesystem
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"a@1.0.0 " + npmHiddenLockFile, "a@1.0.0 " + packageLockFile}
	if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings = %v, want %v and no warning", got, warnings(rows), want)
	}
}

// TestARegularFileNamedNodeModulesIsAbsence: a regular file named node_modules means no install
// record below it exists, so the records are absent, with no warning, and the lockfile is listed.
func TestARegularFileNamedNodeModulesIsAbsence(t *testing.T) {
	home, project := projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21")})
	testutil.WriteFile(t, filepath.Join(project, "node_modules"), "not a directory\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 0 {
		t.Errorf("warnings = %v, want none", got)
	}
	if got := packages(rows); !reflect.DeepEqual(got, []string{"lodash@4.17.21 " + packageLockFile}) {
		t.Errorf("packages = %v", got)
	}
}

// TestAnUnreadPnpScriptLeavesTheDataFileIncomplete: a .pnp.cjs that is there but was not read,
// past the size cap, held by a cloud storage provider or malformed, could embed the state Yarn
// loads, so the rows of .pnp.data.json beside it are listed incomplete, with a warning about the
// data file beside the script's own.
func TestAnUnreadPnpScriptLeavesTheDataFileIncomplete(t *testing.T) {
	data := `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [["stale", [["npm:2.0.0", {"packageLocation": "./", "packageDependencies": []}]]]]}`
	embedded := `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [["embedded", [["npm:1.0.0", {"packageLocation": "./", "packageDependencies": []}]]]]}`
	oversized := yarn4Script(embedded, "\n") + "\n//" + strings.Repeat(" ", maxLockfileSize)
	unread := pnpDataFile + ": " + warnSentences[warnPnpScriptUnread]
	for name, testCase := range map[string]struct {
		script string
		cloud  bool
		found  string
	}{
		"oversized": {script: oversized, found: pnpScriptFile + ": " + warnSentences[projectscan.WarnSourceTooLarge]},
		"cloud":     {script: yarn4Script(embedded, "\n"), cloud: true, found: pnpScriptFile + ": " + warnSentences[projectscan.WarnSourceCloudPlaceholder]},
		"malformed": {script: "module.exports = {}\n", found: pnpScriptFile + ": " + warnSentences[warnLockfileMalformed]},
		"a package's dependencies": {script: yarn4Script(`{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": [["embedded", [["npm:1.0.0", {"packageLocation": "./", "packageDependencies": 5}]]]]}`, "\n"),
			found: pnpScriptFile + ": " + warnSentences[warnLockfileMalformed]},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{pnpDataFile: data, pnpScriptFile: testCase.script})
			saved := seams
			t.Cleanup(func() { seams = saved })
			if testCase.cloud {
				seams.CloudPlaceholder = func(file *os.File) (bool, error) {
					return filepath.Base(file.Name()) == pnpScriptFile, nil
				}
			}
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if got := packages(rows); !reflect.DeepEqual(got, []string{"stale@2.0.0 " + pnpDataFile}) {
				t.Errorf("packages = %v, want the data file's stale", got)
			}
			got := warnings(rows)
			if len(got) != 2 || !strings.HasPrefix(got[0], unread) || !strings.HasPrefix(got[1], testCase.found) {
				t.Errorf("warnings = %v, want %q and %q", got, unread, testCase.found)
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a row is complete: %v", r)
				}
			}
		})
	}
	home, _ := projectWith(t, map[string]string{pnpScriptFile: "module.exports = {}\n"})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], pnpScriptFile+": ") {
		t.Errorf("a malformed script alone: warnings = %v, want only its own", got)
	}
}

// TestPnpmSkippedSnapshotHidesNoInstalledOne: pnpm skips per snapshot, so a package one of whose
// snapshots pnpm skipped and another installed is listed, and one all of whose snapshots it
// skipped is not. lockfileVersion 9.0 lists the snapshots apart from the package, and 6.0 keys
// each snapshot in `packages:`, where two of one version merge into one row.
func TestPnpmSkippedSnapshotHidesNoInstalledOne(t *testing.T) {
	v9 := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n\nsnapshots:\n\n  foo@1.0.0(react@17.0.0):\n    optional: true\n\n  foo@1.0.0(react@18.0.0): {}\n"
	v6 := "lockfileVersion: '6.0'\n\npackages:\n\n  /bar@1.0.0(react@17.0.0):\n    resolution: {integrity: " +
		integrityB + "}\n\n  /bar@1.0.0(react@18.0.0):\n    resolution: {integrity: " + integrityB + "}\n"
	for name, testCase := range map[string]struct {
		lock, modules string
		listed        bool
	}{
		"9.0, one snapshot skipped":   {v9, `{"skipped": ["foo@1.0.0(react@17.0.0)"]}`, true},
		"9.0, every snapshot skipped": {v9, `{"skipped": ["foo@1.0.0(react@17.0.0)", "foo@1.0.0(react@18.0.0)"]}`, false},
		"6.0, one snapshot skipped":   {v6, "skipped:\n  - /bar/1.0.0(react@17.0.0)\n", true},
		"6.0, every snapshot skipped": {v6, "skipped:\n  - /bar/1.0.0(react@17.0.0)\n  - /bar/1.0.0(react@18.0.0)\n", false},
	} {
		home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: testCase.lock, pnpmModulesFile: testCase.modules})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); (len(got) == 1) != testCase.listed || len(got) > 1 {
			t.Errorf("%s: packages = %v, want listed %v", name, got, testCase.listed)
		}
		if got := warnings(rows); len(got) != 0 {
			t.Errorf("%s: warnings = %v", name, got)
		}
	}
}

// TestPnpm8SkippedPathsNameA60Key: pnpm 7 and 8 write a 6.0 lock.yaml key as `/foo@1.0.0` and name
// the same snapshot `/foo/1.0.0` in .modules.yaml (convertLockfileV6DepPathToV5DepPath in
// inlineSpecifiersLockfileConverters.ts at v8.15.9), so a package named that way is not listed. A
// path pnpm 8 left there names no 9.0 key.
func TestPnpm8SkippedPathsNameA60Key(t *testing.T) {
	keys := []string{"/fsevents@2.3.3", "/@esbuild/linux-x64@0.17.12", "/peer@1.0.0(@scope/host@2.0.0)",
		"registry.npmmirror.com/mirrored@1.0.0", "registry.npmmirror.com/@scope/mirrored@1.0.0", "/kept@1.0.0"}
	lock := "lockfileVersion: '6.0'\n\npackages:\n"
	for _, key := range keys {
		lock += "\n  " + key + ":\n    resolution: {integrity: " + integrityA + "}\n    optional: true\n"
	}
	skipped := `{"skipped": ["/fsevents/2.3.3", "/@esbuild/linux-x64/0.17.12", "/peer/1.0.0(@scope/host@2.0.0)", ` +
		`"registry.npmmirror.com/mirrored/1.0.0", "registry.npmmirror.com/@scope/mirrored/1.0.0"]}`
	v9 := "lockfileVersion: '9.0'\n\npackages:\n\n  fsevents@2.3.3:\n    resolution: {integrity: " + integrityA + "}\n"
	for _, test := range []struct{ lock, want string }{{lock, "kept@1.0.0 "}, {v9, "fsevents@2.3.3 "}} {
		home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: test.lock, pnpmModulesFile: skipped})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); !reflect.DeepEqual(got, []string{test.want + pnpmInstalledLockFile}) ||
			len(warnings(rows)) != 0 {
			t.Errorf("packages = %v, warnings = %v, want %s alone", got, warnings(rows), test.want)
		}
	}
}

// TestPnpmSnapshotsPastTheCapHideNoPackage: with more snapshots in lock.yaml than are kept, a
// package whose kept snapshots are all skipped can have one pnpm installed among those not kept,
// so it is listed, incomplete, with the file truncated.
func TestPnpmSnapshotsPastTheCapHideNoPackage(t *testing.T) {
	var lock strings.Builder
	lock.WriteString("lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n  kept@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\nsnapshots:\n\n  foo@1.0.0(react@17.0.0):\n    optional: true\n")
	for index := range maxRecordsPerFile {
		lock.WriteString("  kept@1.0.0(p" + strconv.Itoa(index) + "@1.0.0): {}\n")
	}
	lock.WriteString("  foo@1.0.0(react@18.0.0): {}\n")
	home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: lock.String(),
		pnpmModulesFile: `{"skipped": ["foo@1.0.0(react@17.0.0)"]}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"foo@1.0.0 " + pnpmInstalledLockFile,
		"kept@1.0.0 " + pnpmInstalledLockFile}) {
		t.Errorf("packages = %v, want foo and kept listed", got)
	}
	for _, r := range rows {
		if r["package_name"] == "foo" && r["scan_complete"] != "0" {
			t.Errorf("row = %v, want incomplete", r)
		}
	}
	if got := warnings(rows); len(got) != 1 ||
		!strings.HasPrefix(got[0], pnpmInstalledLockFile+": "+warnSentences[warnEntriesTruncated]) {
		t.Errorf("warnings = %v, want the truncation", got)
	}
}

// TestASplitLoaderWithoutItsDataFile: a split .pnp.cjs loads its state from .pnp.data.json, so
// with no data file beside it the packages Yarn would load cannot be listed, which a row about
// .pnp.cjs says. A data file that is there, even with no packages, or that has its own finding,
// adds no such row.
func TestASplitLoaderWithoutItsDataFile(t *testing.T) {
	missing := pnpScriptFile + ": " + warnSentences[warnPnpDataMissing]
	for name, testCase := range map[string]struct {
		files    map[string]string
		warnings []string
	}{
		"no data file":        {map[string]string{pnpScriptFile: pnpSplitScript}, []string{missing}},
		"an empty data file":  {map[string]string{pnpScriptFile: pnpSplitScript, pnpDataFile: `{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": []}`}, nil},
		"a malformed one":     {map[string]string{pnpScriptFile: pnpSplitScript, pnpDataFile: "{"}, []string{pnpDataFile + ": " + warnSentences[warnLockfileMalformed]}},
		"an embedding script": {map[string]string{pnpScriptFile: yarn4Script(`{"ignorePatternData": null, "fallbackExclusionList": [], "fallbackPool": [], "packageRegistryData": []}`, "\n")}, nil},
	} {
		home, _ := projectWith(t, testCase.files)
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		got := warnings(rows)
		if len(got) != len(testCase.warnings) {
			t.Errorf("%s: warnings = %v, want %v", name, got, testCase.warnings)
			continue
		}
		for index, prefix := range testCase.warnings {
			if !strings.HasPrefix(got[index], prefix) {
				t.Errorf("%s: warning %q, want %q", name, got[index], prefix)
			}
		}
	}
}

// TestPnpmSkippedSnapshotWithAnExplicitKey: a snapshot key longer than 1,024 characters, which
// js-yaml writes as `? key` with `:` or `: <first field>` on the next line, is one snapshot, so
// a package with that snapshot installed and another skipped is listed.
func TestPnpmSkippedSnapshotWithAnExplicitKey(t *testing.T) {
	long := "foo@1.0.0(react@18.0.0)(" + strings.Repeat("p", 1100) + "@1.0.0)"
	for name, snapshot := range map[string]string{
		"alone":   "  ? '" + long + "'\n  :\n    optional: true\n",
		"compact": "  ? '" + long + "'\n  : optional: true\n",
	} {
		lock := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA +
			"}\n\nsnapshots:\n\n  foo@1.0.0(react@17.0.0): {}\n\n" + snapshot
		for modules, listed := range map[string]bool{`{"skipped": ["foo@1.0.0(react@17.0.0)"]}`: true,
			`{"skipped": ["foo@1.0.0(react@17.0.0)", "` + long + `"]}`: false} {
			home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: lock, pnpmModulesFile: modules})
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			if got := packages(rows); (len(got) == 1) != listed || len(got) > 1 {
				t.Errorf("%s, listed %v: packages = %v", name, listed, got)
			}
			if got := warnings(rows); len(got) != 0 {
				t.Errorf("%s: warnings = %v", name, got)
			}
		}
	}
}

// TestPnpmRepeatedSnapshotKeyInTheInstallRecord: a lock.yaml that repeats a snapshot key, in the
// plain form or as a long `? key` that decodes to one read before, is malformed, so it lists no
// package and has its own warning row.
func TestPnpmRepeatedSnapshotKeyInTheInstallRecord(t *testing.T) {
	long := "foo@1.0.0(" + strings.Repeat("p", 1100) + "@1.0.0)"
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA +
		"}\n\nsnapshots:\n\n"
	for name, snapshots := range map[string]string{
		"plain":        "  foo@1.0.0: {}\n  foo@1.0.0: {}\n",
		"explicit key": "  '" + long + "': {}\n  ? " + long + "\n  : optional: true\n",
	} {
		home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: head + snapshots,
			pnpmModulesFile: `{"skipped": []}`})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); len(got) != 0 {
			t.Errorf("%s: packages = %v, want none", name, got)
		}
		want := pnpmInstalledLockFile + ": " + warnSentences[warnLockfileMalformed]
		if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("%s: warnings = %v, want %q", name, got, want)
		}
	}
}

// TestPnpmSkippedPeerVariantKeepsAPackageWithNoSnapshot: a 9.0 lock.yaml package with no snapshot
// is hidden only by a skipped path equal to its key, so a skipped peer variant of it, which equals
// no key, leaves it listed.
func TestPnpmSkippedPeerVariantKeepsAPackageWithNoSnapshot(t *testing.T) {
	lock := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for skipped, want := range map[string][]string{
		"foo@1.0.0(react@18.0.0)": {"foo@1.0.0 " + pnpmInstalledLockFile},
		"foo@1.0.0":               nil,
	} {
		home, _ := projectWith(t, map[string]string{pnpmInstalledLockFile: lock,
			pnpmModulesFile: `{"skipped": ["` + skipped + `"]}`})
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := packages(rows); !reflect.DeepEqual(got, want) || len(warnings(rows)) != 0 {
			t.Errorf("%s: packages = %v, warnings %v, want %v", skipped, got, warnings(rows), want)
		}
	}
}
