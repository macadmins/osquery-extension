package js_packages

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Corepack keeps each package manager it downloads in an install folder in the account's home,
// one directory per name and version, `<folder>/<name>/<version>`, and writes a `.corepack` file
// in it, `{"locator": ..., "bin": ..., "hash": "<algorithm>.<hex>"}`, before it moves the
// directory into place, so a version directory with one is a finished download (installVersion
// in corepackUtils.ts in nodejs/corepack at v0.37.0). The version directory's name is the semantic
// version without its build metadata, and that copy is what runs when a project pins that version.
//
// The folder is `$COREPACK_HOME`, or `node/corepack` under `$XDG_CACHE_HOME`, `%LOCALAPPDATA%`
// or the home's `.cache` (`AppData/Local` on Windows), in that order (getCorepackHomeFolder in
// folderUtils.ts). Corepack 0.25.0 and later add `v1` to it, and 0.20.0 to 0.24.1 do not and
// were the first to write `.corepack`. An environment variable is the account's own and is not
// visible here, so only the default folder is read, `.cache/node/corepack` on macOS and Linux and
// `AppData/Local/node/corepack` on Windows, where `%LOCALAPPDATA%` is that folder unless the
// account moved it, in both layouts.

// corepackMarkerFile is the file a finished download has in its version directory, and the
// source_file of a Corepack row.
const corepackMarkerFile = ".corepack"

// maxCorepackMarkerSize bounds the read of one .corepack file, which holds a locator, a bin map
// and a hash: a few hundred bytes.
const maxCorepackMarkerSize = 64 << 10

// maxCorepackVersions bounds the entries read in one package manager's directory.
const maxCorepackVersions = 1000

// corepackFolders returns the install folders read in a home, relative to it, 0.25.0's first.
func corepackFolders() []string {
	base := filepath.Join(".cache", "node", "corepack")
	if runtime.GOOS == "windows" {
		base = filepath.Join("AppData", "Local", "node", "corepack")
	}
	return []string{filepath.Join(base, "v1"), base}
}

// corepackRows lists, for each install folder, one installed row per finished download of npm,
// pnpm or yarn, with the folder as project_path and .corepack as source_file. The version is the
// directory's name, listed when it is in the npm version grammar, and a directory with another
// name, such as the encoded URL Corepack names a custom download by, is counted in
// entries_dropped. A directory without .corepack, which Corepack downloads again, is passed over.
// A valid `hash` in .corepack makes integrity_recorded 1, as a hash in packageManager does, and
// any other is counted in values_dropped. A .corepack that is not a JSON object, the form
// Corepack writes, is js_lockfile_malformed, and its version is not listed. A folder this scan
// cannot open, such as one behind a symbolic link, a version directory that is a link, and a
// .corepack it cannot read are each a finding. Each folder's rows are complete unless it has one.
// A folder a project_path constraint does not name is not read. The budget is checked before each
// folder's probe, listing and .corepack read, and a stop leaves the folder being read incomplete
// and the rest unread.
func corepackRows(scope projectscan.HomeScope) []row {
	home, owner := scope.Home, scope.Owner
	var rows []row
	for _, folder := range corepackFolders() {
		path := filepath.Join(home, folder)
		if !scope.Wanted(path) {
			continue
		}
		// The folder is probed as a project's directory is before anything in it is listed, so
		// one on a network or userspace filesystem the home is not on, or that a cloud storage
		// provider stores, is reported and not enumerated. A missing folder is silent, and a
		// symbolic link is left for the listing, which reports it. A folder stored elsewhere is one
		// corepack_folder_stored_elsewhere row, and the provider's folder is checked by
		// name first, so nothing in it is opened. The budget is checked before the probe, which
		// can stall on a network mount, and a stop leaves this folder and the rest unread.
		if !scope.Continue() {
			break
		}
		var stored fsscan.ErrClass
		var probe error
		cloud := seams.UnderCloudStorage(folder)
		if !cloud {
			probe = seams.ProbeProject(home, folder)
		}
		switch storage := fsscan.ClassifyError(probe); {
		case cloud, storage == fsscan.ClassCloudPlaceholder:
			stored = fsscan.ClassCloudPlaceholder
		case storage == fsscan.ClassAbsent || fsscan.IsNotDirectory(probe):
			continue
		case storage == fsscan.ClassNone, storage == fsscan.ClassRefusedPath,
			storage == scope.Storage:
		case storage == fsscan.ClassNetworkFilesystem, storage == fsscan.ClassUserspaceFilesystem:
			stored = storage
		default:
			rows = append(rows, row{ProjectPath: path, SourceFile: corepackMarkerFile,
				Warning: corepackFailure(probe)})
			continue
		}
		if stored != "" {
			rows = append(rows, row{ProjectPath: path, SourceFile: corepackMarkerFile,
				Warning: projectscan.Warning{Code: warnCorepackElsewhere, Class: stored}})
			continue
		}
		gathered := newCollector("")
		var findings []projectscan.Warning
		stopped := false
		for _, name := range []string{"npm", "pnpm", "yarn"} {
			if stopped = !scope.Continue(); stopped {
				break
			}
			managerDir := filepath.Join(folder, name)
			// A manager's directory is probed before it is listed too, as it can be a mount the
			// folder is not on, and one stored elsewhere is a finding, with the others still read.
			if finding := corepackProbe(seams.ProbeProject(home, managerDir),
				scope.Storage); finding != nil {
				findings = append(findings, *finding)
				continue
			}
			// The probe can stall on a mount, so the budget is checked again before the listing.
			if stopped = !scope.Continue(); stopped {
				break
			}
			versions, links, truncated, err := listSubdirNames(home, managerDir,
				maxCorepackVersions)
			if err != nil {
				findings = append(findings, corepackFailure(err))
				continue
			}
			if links > 0 {
				findings = append(findings, projectscan.Warning{Code: projectscan.WarnSourceLinkRefused})
			}
			if truncated {
				findings = append(findings,
					projectscan.Warning{Code: warnEntriesTruncated, Limit: maxCorepackVersions})
			}
			for _, version := range versions {
				if stopped = !scope.Continue(); stopped {
					break
				}
				// A version directory can be a mount too, and its .corepack is read only when it
				// is on the home's storage, after the budget is checked again.
				versionDir := filepath.Join(managerDir, version)
				if finding := corepackProbe(seams.ProbeProject(home, versionDir),
					scope.Storage); finding != nil {
					findings = append(findings, *finding)
					continue
				}
				if stopped = !scope.Continue(); stopped {
					break
				}
				found, finding, finished := corepackVersion(home, owner, versionDir, name, version)
				if finding != nil {
					findings = append(findings, *finding)
				}
				// installVersion names the folder by SemVer.version, which has no build metadata
				// (corepackUtils.ts at v0.37.0), so a name with one is a folder Corepack never
				// installs to or runs from, such as a copied backup, and is counted.
				if finished && strings.Contains(version, "+") {
					gathered.drop()
				} else if finished {
					gathered.add(found)
				}
			}
		}
		result := gathered.finish()
		if result.Dropped > 0 {
			findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
		}
		if result.DroppedValues > 0 {
			findings = append(findings,
				projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
		}
		// One finding of each kind is reported per folder, so a link on the way to it, which each
		// package manager's listing meets, is one row.
		seen := make(map[projectscan.Warning]bool, len(findings))
		// Keeps the first of each finding, in order.
		findings = slices.DeleteFunc(findings, func(finding projectscan.Warning) bool {
			repeated := seen[finding]
			seen[finding] = true
			return repeated
		})
		for _, entry := range result.Entries {
			entry.SourceFile = corepackMarkerFile
			rows = append(rows, row{Entry: entry, ProjectPath: path, SourceFile: corepackMarkerFile,
				ScanComplete: len(findings) == 0 && !stopped})
		}
		for _, finding := range findings {
			rows = append(rows, row{ProjectPath: path, SourceFile: corepackMarkerFile, Warning: finding})
		}
		if stopped {
			break
		}
	}
	return rows
}

// listSubdirNames lists a package manager's version directories. Tests replace it to see when the
// scan lists one.
var listSubdirNames = fsscan.ListSubdirNames

// readCorepackMarker reads a version directory's .corepack. Tests replace it to see when the scan
// reads one.
var readCorepackMarker = fsscan.ReadProjectFile

// corepackProbe returns the finding for a manager's or a version's directory a probe found in a
// cloud storage provider's folder, or on a network or userspace filesystem the home is not on,
// which is not listed or read, or for a probe that failed for another reason, which leaves its
// storage undecided, so it is not listed or read either. A directory that is absent, not one or
// a symbolic link is left for the listing or the read, which reports it, and nil is returned.
func corepackProbe(probe error, home fsscan.ErrClass) *projectscan.Warning {
	switch storage := fsscan.ClassifyError(probe); {
	case storage == fsscan.ClassCloudPlaceholder,
		(storage == fsscan.ClassNetworkFilesystem || storage == fsscan.ClassUserspaceFilesystem) &&
			storage != home:
		return &projectscan.Warning{Code: warnCorepackElsewhere, Class: storage}
	case storage == fsscan.ClassNone, storage == fsscan.ClassAbsent,
		storage == fsscan.ClassRefusedPath, storage == home, fsscan.IsNotDirectory(probe):
		return nil
	}
	failure := corepackFailure(probe)
	return &failure
}

// corepackVersion reads one version directory's .corepack. finished reports a .corepack that is a
// JSON object, and finding a problem to report about it.
func corepackVersion(home, owner, versionDir, name, version string) (found candidate,
	finding *projectscan.Warning, finished bool) {
	data, err := readCorepackMarker(home, versionDir, corepackMarkerFile,
		seams.ReadOpts(maxCorepackMarkerSize, owner))
	if err != nil {
		if fsscan.ClassifyError(err) == fsscan.ClassAbsent || fsscan.IsNotDirectory(err) {
			return candidate{}, nil, false
		}
		failure := corepackFailure(err)
		return candidate{}, &failure, false
	}
	// Corepack reads .corepack as UTF-8 text (installVersion in corepackUtils.ts at v0.37.0), so a
	// byte sequence that is not UTF-8 is not modeled, as in a lockfile or install record.
	if line := invalidUTF8Line(data); line > 0 {
		return candidate{}, &projectscan.Warning{Code: warnLockfileFormUnmodeled, Line: line}, false
	}
	if result, refused := refusedJSON(data); refused {
		code := warnLockfileMalformed
		if result.FormUnmodeled {
			code = warnLockfileFormUnmodeled
		}
		return candidate{}, &projectscan.Warning{Code: code, Line: result.ErrorLine}, false
	}
	var hashRaw []byte
	// A key with an unpaired surrogate escape, which jsonKey refuses, is not `hash` to
	// Corepack's JSON.parse, so it is passed over.
	jsonMembers(data, func(key string, value []byte) bool {
		if key == "hash" {
			hashRaw = value
		}
		return true
	})
	// Corepack's installVersion reads the `hash` and `bin` of any other JSON value but null as
	// missing and reuses the directory, which runVersion runs with the binary Corepack's own
	// configuration names (corepackUtils.ts at v0.37.0), so such a marker, which Corepack never
	// writes, is not modeled. For null, the read of `hash` throws a TypeError with no `code`,
	// which installVersion catches as it does the JSON.parse error and downloads the version
	// again, as for text that is not JSON.
	if !jsonObject(data) {
		if jsonNull(bytes.TrimSpace(data)) {
			return candidate{}, &projectscan.Warning{Code: warnLockfileMalformed}, false
		}
		return candidate{}, &projectscan.Warning{Code: warnLockfileFormUnmodeled}, false
	}
	found = candidate{name: name, version: version, kind: kindRemote,
		dependencyType: dependencyTypePackageManager}
	// A hash that is present and not a string, null included, is a value that is not a digest.
	// Any hash present is recorded, as Corepack writes one for what it downloaded.
	var hash string
	if hashRaw != nil {
		found.checksumOnly = true
		if hashRaw[0] == '"' && json.Unmarshal(hashRaw, &hash) == nil {
			corepackDigest(&found, hash)
		} else {
			found.checksumUnread = true
		}
	}
	return found, nil, true
}

// corepackFailure is the finding for a folder or file the scan found and did not read: a link it
// does not follow, content a cloud storage provider holds, or another failure as a project's
// source file reports it.
func corepackFailure(err error) projectscan.Warning {
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassRefusedPath:
		return projectscan.Warning{Code: projectscan.WarnSourceLinkRefused}
	case fsscan.ClassCloudPlaceholder:
		return projectscan.Warning{Code: projectscan.WarnSourceCloudPlaceholder}
	}
	if failure, report := projectscan.ReadFailure(err, maxCorepackMarkerSize); report {
		return failure
	}
	return projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
}
