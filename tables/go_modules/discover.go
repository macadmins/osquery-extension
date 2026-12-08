package go_modules

import (
	"os"
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then two known files in
// each: go.mod and go.sum at the project root. It never walks a directory tree. See
// pkg/devclients for why the project lists replace a walk, and the table README for what that
// costs. The scan itself is pkg/projectscan's; this file supplies what is specific to Go.
//
// Only the project root is read. A repository whose module lives in a subdirectory, or a
// go.work that names several modules, contributes only what sits at the root.

// Source files read in each project, in the order they are read.
const (
	goModFile = "go.mod"
	goSumFile = "go.sum"
	// goWorkFile is checked for presence only: workspace discovery is not supported.
	goWorkFile = "go.work"
)

// maxGoFileSize bounds the read of one go.mod or go.sum. The largest measured on the development
// machine, Fleet's go.sum, is 115 KB; 2 MiB is about eighteen times that. The size cap bounds
// the bytes read, and maxEntriesPerFile bounds the rows a file can produce from them.
const maxGoFileSize = 2 << 20

// maxRows bounds the module rows one query returns across every account, so a host where users
// control many large manifests cannot grow the extension's memory without limit. A project the
// size of Fleet produces about 1,000 rows, so the cap holds about fifty of them. Reaching it is
// reported, and the module rows kept from the project it stops in are marked incomplete.
const maxRows = 50000

// maxOutputBytes bounds the bytes of module rows one query returns across every account, as
// maxRows bounds their number. A row's size is bounded by Scanner.RowBytes. 32 MiB is above the
// realistic output at the row cap, about 22 MiB, so it binds only when rows are unusually long,
// as a crafted manifest can make them: three 512-byte module paths and a long project path on
// each of 50,000 rows would otherwise be well over 100 MiB.
const maxOutputBytes = 32 << 20

// Where a project's content is stored decides whether this table reads it. A project stored
// with a cloud storage provider, or on a network filesystem, is inventoried where it is stored,
// so it is counted and not read. These are the checks, as variables so tests can substitute
// them: a network mount and a cloud placeholder cannot be created in a test.
var (
	underCloudStorage = fsscan.UnderCloudStorage
	probeProject      = fsscan.ProbeProjectDir
	// roamingAppDataFor reads an account's registry hive on Windows. Tests use temporary homes
	// with no hive, so they substitute it.
	roamingAppDataFor = fsscan.RoamingAppDataFor
	// openGoWork opens a project's go.work. Tests substitute it to return the refusal Windows
	// gives a storage provider's reparse point.
	openGoWork = fsscan.OpenBeneath
	// cloudPlaceholder is nil in production, which selects fsscan.IsCloudPlaceholder.
	cloudPlaceholder func(*os.File) (bool, error)
)

// seams hands the scan the checks above as they are when it reads them.
func seams() projectscan.Seams {
	return projectscan.Seams{UnderCloudStorage: underCloudStorage, ProbeProject: probeProject,
		RoamingAppDataFor: roamingAppDataFor, CloudPlaceholder: cloudPlaceholder}
}

// row is one module version, or one diagnostic, before publication. A diagnostic row about one
// module file carries it as SourceFile.
type row = projectscan.Row[moduleEntry, projectInfo]

// projectInfo is what a project's go.mod says about the project, repeated on each of its rows.
type projectInfo struct {
	ProjectModule string
	GoDirective   string
	Toolchain     string
}

// warning and warnCode are the scan's finding type, which this table extends with its own codes.
type (
	warning  = projectscan.Warning
	warnCode = projectscan.Code
)

// scanner is the scan of go.mod and go.sum at each recorded project's root.
var scanner = projectscan.Scanner[moduleEntry, projectInfo, parseResult]{
	Files:          []string{goModFile, goSumFile},
	MaxFileSize:    maxGoFileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	Seams:          seams,
	Parse:          parseFile,
	Build:          buildRows,
	Publish:        publish,
	Observe:        workspaceAt,
	ObserveCode:    warnWorkspaceUnsupported,
}

// parseFile parses one module file read in full. Each reason a file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(file string, data []byte) projectscan.Parsed[parseResult] {
	var result parseResult
	if file == goModFile {
		var parseErr error
		if result, parseErr = parseGoMod(data); parseErr != nil {
			return projectscan.Parsed[parseResult]{Unusable: true,
				Findings: []warning{{Code: warnGoModMalformed}}}
		}
	} else {
		result = parseGoSum(data)
	}

	var findings []warning
	if result.PartialLine > 0 {
		findings = append(findings, warning{Code: warnGoModPartial, Line: result.PartialLine})
	}
	if result.ConflictingReplaces > 0 {
		findings = append(findings, warning{Code: warnReplaceConflict, Count: result.ConflictingReplaces})
	}
	if result.ChecksumConflicts > 0 {
		findings = append(findings, warning{Code: warnChecksumConflict, Count: result.ChecksumConflicts})
	}
	if result.Truncated {
		findings = append(findings, warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.MalformedLines > 0 {
		findings = append(findings, warning{Code: warnGoSumMalformed, Count: result.MalformedLines})
	}
	if result.Dropped > 0 {
		findings = append(findings, warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.DroppedValues > 0 {
		findings = append(findings, warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows merges a project's go.mod and go.sum into one row per module version.
func buildRows(_ devclients.Project, files []parseResult) []row {
	goMod, goSum := files[0], files[1]
	base := row{Project: projectInfo{ProjectModule: goMod.ProjectModule,
		GoDirective: goMod.GoDirective, Toolchain: goMod.ToolchainDirective}}
	entries := mergeEntries(goMod.Entries, goSum.Entries)
	rows := make([]row, 0, len(entries))
	for _, entry := range entries {
		r := base
		r.Entry = entry
		rows = append(rows, r)
	}
	return rows
}

// workspaceAt reports whether a project has a go.work at its root. Only its presence is
// reported, so nothing is read. A regular file counts, and a directory or a device named go.work
// does not. A symbolic link named go.work, a common way to share one workspace file, counts when
// linkTarget follows it to a regular file, and counts unopened when linkTarget declines or the
// target is itself a link, because the link still shows the project is a workspace. A link whose
// target cannot exist, or whose target is a directory or a device, does not count. A go.work,
// or a followed link's target, that is a storage provider's reparse point, which Windows refuses
// before opening it, counts unopened for the same reason, whatever the provider holds there.
//
// A go.work at the root is counted whether or not the root has a go.mod: without one, the
// project would look as if it had no Go dependencies; with one, only the root module is listed.
func workspaceAt(home string, homeStorage fsscan.ErrClass, projRel string) bool {
	file, err := openGoWork(home, filepath.Join(projRel, goWorkFile))
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		target, link := linkTarget(home, homeStorage, projRel, goWorkFile)
		switch link {
		case fsscan.LinkDeclined:
			return true
		case fsscan.LinkAbsent:
			return false
		}
		file, err = openGoWork(home, target)
		if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
			return true // a link to another link, which is not walked
		}
	}
	if fsscan.ClassifyError(err) == fsscan.ClassCloudPlaceholder {
		return true
	}
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular()
}

// linkTarget resolves a project's symlinked go.work by one hop, under fsscan.FollowLink's rules,
// with the storage checks the scan uses.
func linkTarget(home string, homeStorage fsscan.ErrClass, projRel, file string) (string,
	fsscan.LinkResult) {
	return fsscan.FollowLink(home, homeStorage, projRel, file, seams().LinkChecks())
}
