package terraform_providers

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lock file
// parser finds. The codes for conditions the go_modules table reports too, such as a truncated
// file or a dropped value, keep that table's names.
const (
	warnLockMalformed    warnCode = "terraform_lock_malformed"
	warnEntriesTruncated warnCode = "entries_truncated"
	warnEntriesDropped   warnCode = "entries_dropped"
	warnEntriesNonASCII  warnCode = "entries_non_ascii_source"
	warnValuesDropped    warnCode = "values_dropped"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for providers,
// and this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "provider row",
	Rows:    "provider rows",
	Items:   "providers",
	File:    "lock file",
	Files:   "lock files",
	Sources: ".terraform.lock.hcl",
	Unread:  "its lock file lists no providers or was not read",
}, map[warnCode]string{
	warnLockMalformed: "this .terraform.lock.hcl could not be parsed as a dependency lock file, " +
		"so none of its providers are listed",
	warnEntriesDropped: "provider blocks in this lock file have a source or version outside " +
		"the provider grammar, longer than this table reports, containing a known credential " +
		"format, or no literal version, or repeat a source already listed, and are not listed",
	warnEntriesNonASCII: "provider blocks in this lock file have a source address with " +
		"non-ASCII characters, such as an internationalized registry host, which Terraform " +
		"accepts and this table does not support, so they are not listed",
	warnValuesDropped: "values in this lock file, a provider's constraints or hashes, are " +
		"outside their grammar, longer than this table reports, or not literal strings, so " +
		"they are not reported and the providers are listed without them",
	warnEntriesTruncated: "this lock file lists more providers than this scan reads, so " +
		"providers past the limit are not listed",
})
