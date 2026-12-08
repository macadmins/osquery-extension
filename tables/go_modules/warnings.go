package go_modules

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// The warning column carries a sentence chosen from a closed catalogue plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster,
// the project lists, storage and the output caps, and this file adds the ones for what the Go
// parsers find. Where a condition is the same one mcp_servers reports -- the account roster, the
// client project lists, the editor workspace records -- the code and sentence match that table's,
// so an operator reading either table sees one wording for one fact.
const (
	warnWorkspaceUnsupported warnCode = "go_workspace_unsupported"

	warnGoModMalformed   warnCode = "go_mod_malformed"
	warnGoModPartial     warnCode = "go_mod_partial"
	warnReplaceConflict  warnCode = "go_mod_replace_conflict"
	warnChecksumConflict warnCode = "go_sum_checksum_conflict"
	warnEntriesTruncated warnCode = "entries_truncated"
	warnGoSumMalformed   warnCode = "go_sum_malformed"
	warnEntriesDropped   warnCode = "entries_dropped"
	warnValuesDropped    warnCode = "values_dropped"
)

// warnSentences holds the one sentence each code renders as: the scan's, worded for modules, and
// this table's own.
var warnSentences = projectscan.Catalogue(projectscan.Vocabulary{
	Row:     "module row",
	Rows:    "module rows",
	Items:   "modules",
	File:    "module file",
	Files:   "module files",
	Sources: "go.mod or go.sum",
	Unread:  "its module files were not read",
}, map[warnCode]string{
	warnWorkspaceUnsupported: "recorded projects have a go.work file, and workspace discovery " +
		"is not supported in this version: a module at the project root is listed, and the " +
		"other modules the workspace names are not",
	warnGoModMalformed: "this go.mod could not be parsed, so its requirements and replacements " +
		"are missing from this project's rows",
	warnGoModPartial: "this go.mod did not pass strict parsing; its requirements were " +
		"recovered and are listed, and its replace directives were not read",
	warnReplaceConflict: "replace directives in this go.mod send the same module to " +
		"different targets, which the go command refuses; the requirements they govern are " +
		"listed without a replacement",
	warnGoSumMalformed: "lines in this go.sum are not in the module, version and hash form " +
		"and were skipped",
	warnEntriesDropped: "entries in this file have a module path or version outside the Go " +
		"module grammar, longer than this table publishes, or containing a known credential " +
		"format, and are not listed",
	warnValuesDropped: "values in this go.mod, a replacement target or the module, go or " +
		"toolchain line, are outside their grammar, longer than this table publishes, or contain " +
		"a known credential format, so they are not published and the rows are listed with that " +
		"column empty",
	warnChecksumConflict: "this go.sum records different hashes for the same module version, " +
		"which the go command treats as a record it cannot trust; the module version is still " +
		"listed, without that hash",
	warnEntriesTruncated: "this module file lists more entries than this scan reads, so " +
		"entries past the limit are not listed",
})
