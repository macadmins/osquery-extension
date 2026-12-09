package js_packages

import (
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then the known lockfiles in
// each: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock and bun.lock at the
// project root. It never walks a directory tree. See pkg/devclients for why the project lists
// replace a walk, and the table README for what that costs. The scan itself is pkg/projectscan's,
// and this file supplies what is specific to JavaScript package managers.
//
// Only the project root is read. A monorepo whose packages each have their own lockfile
// contributes only the one at the root, and the lockfile of a pnpm, Yarn or npm workspace root
// already lists the packages of its members.

// Source files read in each project, in the order they are read.
const (
	packageLockFile = "package-lock.json"
	shrinkwrapFile  = "npm-shrinkwrap.json"
	pnpmLockFile    = "pnpm-lock.yaml"
	yarnLockFile    = "yarn.lock"
	bunLockFile     = "bun.lock"
	// bunBinaryFile is checked for presence only: the binary format is not parsed.
	bunBinaryFile = "bun.lockb"
)

// lockfiles are the files read at a project root, in order.
var lockfiles = []string{packageLockFile, shrinkwrapFile, pnpmLockFile, yarnLockFile, bunLockFile}

// maxLockfileSize bounds the read of one lockfile. The largest measured on the development
// machine, a monorepo's package-lock.json, is under 6 MiB, and 16 MiB is about three times that.
// The size cap bounds the bytes read, maxRecordsPerFile the records a parse reads from them, and
// maxEntriesPerFile the rows a file can produce.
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
// lockfile sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// scanner is the scan of the lockfiles at each recorded project's root.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          lockfiles,
	MaxFileSize:    maxLockfileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lockfile refused as a symbolic link is reported even beside no readable one: a project
	// that keeps its lockfile behind a link would otherwise read as one with no packages.
	ReportRefusedLink: true,
	// Each row comes from one lockfile, so its scan_complete describes that lockfile alone.
	CompletePerSource: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
	Observe:           binaryLockAt,
	ObserveCode:       warnBinaryBunLockfile,
}

// parseFile parses one lockfile read in full, by its name. Each reason the file's listing is
// short is one finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	var result parseResult
	switch file {
	case pnpmLockFile:
		result = parsePnpm(data)
	case yarnLockFile:
		result = parseYarn(data)
	case bunLockFile:
		result = parseBun(data)
	default:
		result = parseNPM(data)
	}
	if result.Malformed {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockfileMalformed, Line: result.ErrorLine}}}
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
	for index := range result.Entries {
		result.Entries[index].SourceFile = file
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows lists one row per package in each of a project's lockfiles. A package a project's
// lockfiles pin at the same version is a row for each lockfile, because source_file says where
// each came from.
func buildRows(_ devclients.Project, files []parseResult) []row {
	var rows []row
	for _, file := range files {
		for _, entry := range file.Entries {
			rows = append(rows, row{Entry: entry, SourceFile: entry.SourceFile})
		}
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
