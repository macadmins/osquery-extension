package js_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lockfile
// parsers find. The codes for conditions the go_modules and terraform_providers tables report
// too, such as a truncated file or a dropped value, keep their names.
const (
	warnLockfileMalformed   warnCode = "js_lockfile_malformed"
	warnLockfileUnsupported warnCode = "js_lockfile_version_unsupported"
	warnBinaryBunLockfile   warnCode = "bun_lockb_unsupported"
	warnEntriesTruncated    warnCode = "entries_truncated"
	warnWorkspacesTruncated warnCode = "js_workspace_patterns_truncated"
	warnEntriesDropped      warnCode = "entries_dropped"
	warnValuesDropped       warnCode = "values_dropped"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages,
// and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "package row",
	Rows:    "package rows",
	Items:   "packages",
	File:    "lockfile",
	Files:   "lockfiles",
	Sources: "package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock",
	Unread:  "its lockfiles list no packages or were not read",
}, map[warnCode]string{
	warnLockfileMalformed: "this lockfile could not be parsed as the format its name says, so " +
		"none of its packages are listed",
	warnLockfileUnsupported: "this lockfile declares a format version this table does not read, " +
		"so none of its packages are listed",
	warnBinaryBunLockfile: "recorded projects have a binary bun.lockb, which this table does " +
		"not read: the packages of a bun.lock beside it are listed, and a project with only a " +
		"bun.lockb lists none",
	warnEntriesDropped: "entries in this lockfile have a name or version outside the npm " +
		"package grammar, longer than this table reports, containing a known credential " +
		"format, or no semantic version, are not structured as the format writes an entry, or " +
		"are nested deeper than this scan reads, and are not listed",
	warnValuesDropped: "values in this lockfile, a package's resolved location or integrity " +
		"record, are outside their grammar, longer than this table reports, or contain a " +
		"known credential format, a query, a password or a user name other than git, so they " +
		"are not reported, and the packages are listed without them; a location's kind and " +
		"host are still reported when they pass their checks",
	warnEntriesTruncated: "this lockfile lists more packages or declared names than this scan " +
		"reads, so packages past the limit are not listed, or are listed with relationships " +
		"that can be incomplete, or, in a Yarn Classic file, an entry that a later entry " +
		"replaces can still be listed",
	warnWorkspacesTruncated: "this lockfile's workspace patterns are more than this scan " +
		"reads, include an extglob or POSIX class it does not read, or are longer than it matches " +
		"against the lockfile's paths, so a workspace member they name can be listed as a package",
})
