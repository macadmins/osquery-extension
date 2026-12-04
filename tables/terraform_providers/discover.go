package terraform_providers

import (
	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// Discovery reads the projects each client recorded for an account, then one known file in
// each: .terraform.lock.hcl at the project root. It never walks a directory tree. See
// pkg/devclients for why the project lists replace a walk, and the table README for what that
// costs. The scan itself is pkg/projectscan's; this file supplies what is specific to Terraform.
//
// Only the project root is read. A repository whose Terraform configuration lives in a
// subdirectory, as in a monorepo with one root module per stack, contributes only what sits at
// the root.

// lockFile is the source file read in each project.
const lockFile = ".terraform.lock.hcl"

// maxLockFileSize bounds the read of one lock file. A lock file contains one block per provider,
// a few kilobytes each, so 1 MiB is far past anything Terraform writes; maxEntriesPerFile bounds
// the rows a file can produce from the bytes read.
const maxLockFileSize = 1 << 20

// maxRows bounds the provider rows one query returns across every account, so a host where users
// control many large lock files cannot grow the extension's memory without limit. Reaching it is
// reported, and the provider rows kept from the project it stops in are marked incomplete.
const maxRows = 20000

// maxOutputBytes bounds the bytes of provider rows one query returns across every account, as
// maxRows bounds their number. A provider locked for every platform reports about 1.5 KB of
// hashes, so the row cap alone can reach this one; it also binds when a crafted lock file makes
// rows unusually long.
const maxOutputBytes = 32 << 20

// seams are the storage checks the scan makes, a variable so tests can substitute them: a
// network mount and a cloud placeholder cannot be created in a test.
var seams = projectscan.DefaultSeams()

// row is one provider lock, or one diagnostic, before publish converts it. A diagnostic row
// about the lock file sets it as SourceFile.
type row = projectscan.Row[lockEntry, struct{}]

// scanner is the scan of .terraform.lock.hcl at each recorded project's root.
var scanner = projectscan.Scanner[lockEntry, struct{}, parseResult]{
	Files:          []string{lockFile},
	MaxFileSize:    maxLockFileSize,
	MaxRows:        maxRows,
	MaxOutputBytes: maxOutputBytes,
	// A lock file refused as a symbolic link is the project's only source, so it is reported.
	ReportRefusedLink: true,
	Seams:             func() projectscan.Seams { return seams },
	Parse:             parseFile,
	Build:             buildRows,
	Publish:           publish,
}

// parseFile parses one lock file read in full. Each reason the file's listing is short is one
// finding, which becomes one diagnostic row.
func parseFile(_ string, data []byte) projectscan.Parsed[parseResult] {
	result := parseLock(data)
	if result.Malformed {
		return projectscan.Parsed[parseResult]{Unusable: true,
			Findings: []projectscan.Warning{{Code: warnLockMalformed, Line: result.ErrorLine}}}
	}
	var findings []projectscan.Warning
	if result.Truncated {
		findings = append(findings,
			projectscan.Warning{Code: warnEntriesTruncated, Limit: maxEntriesPerFile})
	}
	if result.Dropped > 0 {
		findings = append(findings, projectscan.Warning{Code: warnEntriesDropped, Count: result.Dropped})
	}
	if result.NonASCIISources > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnEntriesNonASCII, Count: result.NonASCIISources})
	}
	if result.DroppedValues > 0 {
		findings = append(findings,
			projectscan.Warning{Code: warnValuesDropped, Count: result.DroppedValues})
	}
	return projectscan.Parsed[parseResult]{Value: result, Findings: findings}
}

// buildRows lists one row per provider lock in a project's lock file.
func buildRows(_ devclients.Project, files []parseResult) []row {
	rows := make([]row, 0, len(files[0].Entries))
	for _, entry := range files[0].Entries {
		rows = append(rows, row{Entry: entry})
	}
	return rows
}
