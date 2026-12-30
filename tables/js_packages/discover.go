package js_packages

import (
	"path/filepath"
	"slices"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the known lockfiles in
// each: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock and bun.lock at the
// project root, then package.json for the package manager it pins, and the install records npm,
// pnpm and Yarn Berry write when they install. It never
// walks a directory tree. See pkg/devclients for why the project lists replace a walk, and the
// table README for what that costs. The scan itself is pkg/projectscan's, and this file supplies
// what is specific to JavaScript package managers.
//
// Only the project root, and fixed paths below it, are read. A monorepo whose packages each have
// their own lockfile contributes only the one at the root, and the lockfile of a pnpm, Yarn or npm
// workspace root already lists the packages of its members.

// Lockfiles read at each project root, in the order they are read.
const (
	packageLockFile = "package-lock.json"
	shrinkwrapFile  = "npm-shrinkwrap.json"
	pnpmLockFile    = "pnpm-lock.yaml"
	yarnLockFile    = "yarn.lock"
	bunLockFile     = "bun.lock"
	// bunBinaryFile is checked for presence only: the binary format is not parsed.
	bunBinaryFile = "bun.lockb"
)

// Install records read in each project after the lockfiles, in the order they are read: what the
// last install by npm 7 and later, pnpm 4 and later, and Yarn Berry's node-modules linker or
// Plug'n'Play wrote. Each is a fixed path relative to the project root, read one component at a
// time with symbolic links refused, as a lockfile is. pnpm's record is read only at its default
// place: a virtual store configured elsewhere is not followed.
const (
	npmHiddenLockFile     = "node_modules/.package-lock.json"
	pnpmInstalledLockFile = "node_modules/.pnpm/lock.yaml"
	yarnStateFile         = "node_modules/.yarn-state.yml"
	pnpDataFile           = ".pnp.data.json"
	pnpScriptFile         = ".pnp.cjs"
)

// manifestFile is the project's package.json, read after the lockfiles for the package manager it
// pins for Corepack.
const manifestFile = "package.json"

// pnpmModulesFile is read after the install records and lists no packages. pnpm records in it,
// under `skipped`, the optional packages it did not install, such as another platform's binary,
// which node_modules/.pnpm/lock.yaml still lists.
const pnpmModulesFile = "node_modules/.modules.yaml"

// lockfiles and installRecords are the files read in a project, in order.
var (
	lockfiles      = []string{packageLockFile, shrinkwrapFile, pnpmLockFile, yarnLockFile, bunLockFile}
	installRecords = []string{npmHiddenLockFile, pnpmInstalledLockFile, yarnStateFile, pnpDataFile,
		pnpScriptFile}
)

// maxLockfileSize bounds the read of one lockfile or install record. The largest measured on the
// development computer, a monorepo's package-lock.json, is under 6 MiB, and a .pnp.cjs, which
// contains Yarn's resolver beside the state, is a few MiB. The 16 MiB cap is about three times
// the largest. The size cap bounds the bytes read, maxRecordsPerFile the records a parse reads
// from them, and maxEntriesPerFile the rows a file can produce.
const maxLockfileSize = 16 << 20

// maxRows bounds the package rows one query returns across every account, so a host where users
// control many large lockfiles cannot grow the extension's memory without limit. A project with
// a few thousand packages produces that many rows, so the cap covers a few dozen of them.
// Reaching it is reported, and the package rows kept from the project it stops in are marked
// incomplete.
const maxRows = 100000

// maxOutputBytes bounds the bytes of package rows one query returns across every account, as
// maxRows bounds their number. A row's size is bounded by Scanner.RowBytes. A row takes about
// 600 bytes with a project path, so this is above the output at the row cap and binds only when
// rows are unusually long, as a crafted lockfile can make them.
const maxOutputBytes = 64 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// openBunBinary opens a project's bun.lockb. Tests substitute it to return the refusal Windows
// gives a storage provider's reparse point.
var openBunBinary = fsscan.OpenBeneath

// row is one package, or one diagnostic, before publish converts it. A diagnostic row about one
// lockfile or install record sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// sourceFiles are the lockfiles, package.json, the install records and then pnpm's .modules.yaml,
// in the order they are read.
var sourceFiles = slices.Concat(lockfiles, []string{manifestFile}, installRecords,
	[]string{pnpmModulesFile})

// scanner is the scan of the lockfiles and install records in each recorded project.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          sourceFiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lockfile or install record refused as a symbolic link is reported even beside no readable
	// one: a project that keeps its lockfile behind a link would otherwise read as one with no
	// packages. A node_modules directory that is a link refuses each install record below it.
	ReportRefusedLink: true,
	// Each row comes from one lockfile or install record, so its scan_complete describes that file
	// alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	// A file with a finding is marked, so buildRows can tell a .pnp.cjs that was not read from an
	// absent one.
	Noted:       func(value parseResult) parseResult { value.Noted = true; return value },
	Publish:     publish,
	Observe:     binaryLockAt,
	ObserveCode: warnBinaryBunLockfile,
	// The package managers Corepack downloaded, in its default install folders in each home.
	HomeRows: corepackRows,
}

// parseFile parses one lockfile or install record read in full, by its path. Each reason the
// file's listing is short is one finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	result := parseSource(file, data)
	if result.Malformed && file == manifestFile {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnManifestMalformed, Line: result.ErrorLine}}}
	}
	if result.Malformed {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
	}
	if result.Undecided {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileTabAmbiguous, Line: result.ErrorLine}}}
	}
	if result.FormUnmodeled {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileFormUnmodeled, Line: result.ErrorLine}}}
	}
	if result.Unsupported {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileUnsupported}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		limit := int64(maxEntriesPerFile)
		if result.RecordCapReached {
			limit = maxRecordsPerFile
		}
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: limit})
	} else if result.KeyLimit > 0 {
		// The Classic key cap is reported with the record cap's code and its own limit, and a
		// file the other caps also cut reports theirs, because packages past them are not listed.
		findings = append(findings, projectscan.Warning{Code: warnEntriesTruncated, Limit: result.KeyLimit})
	}
	if result.WorkspaceLimit > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnWorkspacesTruncated, Limit: result.WorkspaceLimit})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	if result.CommentLines > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnCommentUnchecked, Count: result.CommentLines})
	}
	if result.EnginesUnchecked {
		findings = append(findings, projectscan.Warning{Code: warnEnginesUnchecked})
	}
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	result.Present = true
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// parseSource reads one file by its path with the parser for its format. npm, pnpm, Yarn and
// Corepack read each file as UTF-8 text, which turns a byte sequence that is not UTF-8 into
// U+FFFD by the WHATWG rule, one for each maximal invalid subsequence (Utf8DecoderBase::Decode in
// V8's unicode-decoder.cc, which Node's `readFile(file, 'utf8')` reaches), and Bun keeps the
// bytes of a string with no escape as they are (parse_string_utf8_at in json_stage2.rs at
// bun-v1.4.5). Go's decoder writes one U+FFFD for each such byte,
// and the YAML scanners compare the bytes, so two keys or values that differ there can be one to
// the package manager and two to the table, or the reverse. No writer emits such a sequence, so a
// lockfile or install record with one is not modeled, at the line of the first. package.json is
// read for two values only, which parseManifest checks itself.
func parseSource(file string, data []byte) parseResult {
	if line := invalidUTF8Line(data); line > 0 && file != manifestFile {
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	switch file {
	case pnpmLockFile, pnpmInstalledLockFile:
		return parsePnpm(data)
	case yarnLockFile:
		return parseYarn(data)
	case bunLockFile:
		return parseBun(data)
	case npmHiddenLockFile:
		return parseNPMHidden(data)
	case yarnStateFile:
		return parseYarnState(data)
	case pnpDataFile:
		return parsePnpData(data)
	case pnpScriptFile:
		return parsePnpScript(data)
	case pnpmModulesFile:
		return parsePnpmModules(data)
	case manifestFile:
		return parseManifest(data)
	default:
		return parseNPM(data)
	}
}

// buildRows lists one row per package in each of a project's lockfiles and install records, in
// the order of sourceFiles. A package two of a project's files list at the same version is a row
// for each, because source_file says where each came from. Yarn's runtime reads the state a
// .pnp.cjs embeds, and .pnp.data.json only when the script is a split loader, so when the script
// embeds a state, even one with no packages, the data file beside it lists nothing. When the
// script is there but was not read or not usable, whether it embeds a state cannot be
// established: the data file's rows are marked incomplete, and a diagnostic row about the data
// file says why. A split loader with no data file beside it, which Yarn never leaves and whose
// runtime then fails to read its state, has a diagnostic row of its own, unless the data file is
// there and has a finding. Each file's findings are its own and are reported either way.
//
// pnpm's lock.yaml lists the optional packages pnpm skipped, which .modules.yaml names by their
// snapshots' dependency paths, so a package all of whose snapshots .modules.yaml names is not
// listed from lock.yaml, and one with a snapshot pnpm installed is. pnpm decides per snapshot,
// because a snapshot an optional dependency reaches is skipped when it cannot be installed and one
// a required dependency reaches is not (linkPackages in pnpm's core). A path is matched by key, so
// skipping one copy of a package does not hide another copy at the same version, such as a
// tarball, and an entry whose snapshots lock.yaml does not list is matched by its key as written.
// When lock.yaml has more snapshots than are kept, no entry is hidden, because a snapshot pnpm
// installed can be one of those not kept.
// Only an entry with no key is matched by name and version, because pnpm writes a full
// dependency path in the skipped list, so a path that no key equals does not hide a package pnpm
// installed. When lock.yaml lists packages and .modules.yaml is missing, unusable
// or not read in full, which packages were installed cannot be established: lock.yaml's rows are
// marked incomplete, and a diagnostic row about lock.yaml says why, beside any finding about
// .modules.yaml itself.
func buildRows(_ devclients.Project, files []parseResult) []row {
	script := files[slices.Index(sourceFiles, pnpScriptFile)]
	scriptEmbedsState := script.Present && !script.PnpSplitLoader
	scriptUnread := script.Noted && !script.Present
	data := files[slices.Index(sourceFiles, pnpDataFile)]
	dataEntries := data.Entries
	modules := files[slices.Index(sourceFiles, pnpmModulesFile)]
	pnpmFile := files[slices.Index(sourceFiles, pnpmInstalledLockFile)]
	pnpmEntries := pnpmFile.Entries
	// A .modules.yaml with a comment cut off can name other packages than pnpm read in it.
	pnpmShort := len(pnpmEntries) > 0 &&
		(!modules.Present || modules.Truncated || modules.CommentLines > 0)
	// skipped reports whether every snapshot of an entry with keys is skipped. The snapshots of a
	// `packages:` key that several merged entries share are checked once.
	skipped := func(entry lockEntry) bool {
		// With snapshots past the cap not kept, an entry can have one pnpm installed that is not
		// listed, so it is kept, and the file is truncated.
		if pnpmFile.PnpmSnapshotsPartial {
			return false
		}
		for _, key := range entry.pnpmKeys {
			if _, found := modules.SkippedKeys[key]; !found {
				return false
			}
		}
		checked := make(map[string]bool, len(entry.pnpmSnapshotBases))
		for _, base := range entry.pnpmSnapshotBases {
			if checked[base] {
				continue
			}
			checked[base] = true
			for _, key := range pnpmFile.PnpmSnapshots[base] {
				if _, found := modules.SkippedKeys[key]; !found {
					return false
				}
			}
		}
		// A `packages:` key is compared with the skipped paths as pnpm writes them, so a skipped peer
		// variant of a package does not hide the package.
		for _, base := range entry.pnpmBases {
			if _, found := modules.SkippedKeys[base]; !found {
				return false
			}
		}
		return true
	}
	var rows []row
	for index, file := range files {
		if scriptEmbedsState && sourceFiles[index] == pnpDataFile {
			continue
		}
		pnpm := sourceFiles[index] == pnpmInstalledLockFile
		dataShort := scriptUnread && sourceFiles[index] == pnpDataFile
		for _, entry := range file.Entries {
			nameVersion := entry.Name + "\x00" + entry.Version
			keyed := len(entry.pnpmKeys)+len(entry.pnpmBases)+len(entry.pnpmSnapshotBases) > 0
			if pnpm && ((!keyed && modules.Skipped[nameVersion]) ||
				(keyed && skipped(entry))) {
				continue
			}
			// The keys are read only by the skipped-package filter above.
			entry.pnpmKeys, entry.pnpmBases, entry.pnpmSnapshotBases = nil, nil, nil
			rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile,
				Incomplete: (pnpm && pnpmShort) || dataShort})
		}
	}
	if scriptUnread && len(dataEntries) > 0 {
		rows = append(rows, row{SourceFile: pnpDataFile, Incomplete: true,
			Warning: projectscan.Warning{Code: warnPnpScriptUnread}})
	}
	if script.Present && script.PnpSplitLoader && !data.Present && !data.Noted {
		rows = append(rows, row{SourceFile: pnpScriptFile, Incomplete: true,
			Warning: projectscan.Warning{Code: warnPnpDataMissing}})
	}
	if pnpmShort {
		rows = append(rows, row{SourceFile: pnpmInstalledLockFile, Incomplete: true,
			Warning: projectscan.Warning{Code: warnPnpmModulesUnread}})
	}
	return rows
}

// binaryLockAt reports whether a project has a bun.lockb at its root. Only its presence is
// reported, so nothing is read. A regular file counts, and a directory or a device named
// bun.lockb does not. A symbolic link named bun.lockb counts when linkTarget follows it to a
// regular file, and counts unopened when linkTarget declines or the target is itself a link,
// because the link still shows the project used Bun. A link whose target cannot exist, or whose
// target is a directory or a device, does not count. A bun.lockb, or a followed link's target,
// that is a storage provider's reparse point, which Windows refuses before opening it, counts
// unopened for the same reason, whatever the provider stores there, and so does one that is there
// and that another check refuses to open, such as a bun.lockb this process may not open.
func binaryLockAt(home string, homeStorage fsscan.ErrClass, projRel string) bool {
	file, err := openBunBinary(home, filepath.Join(projRel, bunBinaryFile))
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		target, link := fsscan.FollowLink(home, homeStorage, projRel, bunBinaryFile, seams.LinkChecks())
		switch link {
		case fsscan.LinkDeclined:
			return true
		case fsscan.LinkAbsent:
			return false
		}
		file, err = openBunBinary(home, target)
		if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
			return true // a link to another link, which is not walked
		}
	}
	switch fsscan.ClassifyError(err) {
	case fsscan.ClassNone:
	case fsscan.ClassAbsent, fsscan.ClassNotRegular:
		return false
	default:
		// A bun.lockb that is there but is not opened, such as a storage provider's placeholder or
		// one this process may not open, still shows the project used Bun.
		return true
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular()
}
