package projectscan

import (
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// Code is one entry in a table's closed catalogue of findings.
//
// The warning column carries a sentence chosen from the catalogue plus integers and values from
// closed sets, and nothing else. No error text reaches it, because an error from a parser or the
// filesystem can quote the file or the path, and both are user input.
//
// The codes below are the ones the scan itself reports. A table adds its own for what its parser
// finds, and merges both sets of sentences with Catalogue.
type Code string

// The findings about the account roster, the named paths, the budget and the output caps.
const (
	WarnRosterUnreachable    Code = "roster_unreachable"
	WarnRosterQueryFailed    Code = "roster_query_failed"
	WarnRosterAccountUnnamed Code = "roster_account_unnamed"
	WarnAccountNotInspected  Code = "account_not_inspected"
	WarnAccountsHomeUnusable Code = "accounts_home_unusable"
	WarnHomeUnreadable       Code = "home_unreadable"
	WarnAccountNotInRoster   Code = "account_not_in_roster"

	WarnNamedPathNotPublished Code = "project_path_not_published_form"
	WarnNamedPathOutsideHomes Code = "project_path_outside_scanned_homes"
	WarnNamedPathNoRows       Code = "project_path_without_rows"

	WarnBudgetExhaustedPreHome Code = "budget_exhausted_before_home"
	WarnRowLimitPreHome        Code = "row_limit_reached_before_home"
	WarnRowLimitInHome         Code = "row_limit_reached_during_home"
	WarnOutputSizePreHome      Code = "output_size_reached_before_home"
	WarnOutputSizeInHome       Code = "output_size_reached_during_home"
	WarnCancelledPreHome       Code = "cancelled_before_home"
	WarnBudgetExhaustedInHome  Code = "budget_exhausted_during_home"
	WarnCancelledInHome        Code = "cancelled_during_home"
)

// The findings about where projects come from and where they are stored.
const (
	WarnAppDataUndetermined  Code = "appdata_undetermined"
	WarnAppDataRedirectedOut Code = "appdata_redirected_outside_profile"

	WarnProjectListUnreadable     Code = "project_list_unreadable"
	WarnProjectListTruncated      Code = "project_list_truncated"
	WarnWorkspaceListUnreadable   Code = "workspace_list_unreadable"
	WarnWorkspaceListTruncated    Code = "workspace_list_truncated"
	WarnWorkspaceRecordUnreadable Code = "workspace_record_unreadable"
	WarnWorkspaceRecordMalformed  Code = "workspace_record_malformed"
	WarnWorkspaceRecordsOlder     Code = "workspace_records_older"
	WarnProjectOutsideHome        Code = "project_outside_home"
	WarnProjectRemoteOrigin       Code = "project_remote_origin"
	WarnProjectMalformed          Code = "project_path_malformed"
	WarnProjectInCloudStorage     Code = "project_in_cloud_storage"
	WarnProjectOnNetworkFS        Code = "project_on_network_filesystem"
	WarnProjectOnUserspaceFS      Code = "project_on_userspace_filesystem"
	WarnSourceUserspaceFS         Code = "source_userspace_filesystem"
	WarnProjectRefused            Code = "project_read_refused"
	WarnProjectDirUnreadable      Code = "project_directory_unreadable"
)

// The findings about one source file.
const (
	WarnSourceUnreadable  Code = "source_unreadable"
	WarnSourceLinkRefused Code = "source_link_refused"
	WarnSourceTooLarge    Code = "source_too_large"
	WarnSourceUnusable    Code = "source_unusable"
	// WarnSourceCloudPlaceholder is reported only by a Scanner with CompletePerSource, which
	// lists a project's other files beside a file whose content a cloud storage provider stores.
	// It is a finding about that file, not a description of where the project is stored.
	WarnSourceCloudPlaceholder Code = "source_cloud_placeholder"
	// WarnSourceDirElsewhere is about a file below a directory in the project that is a mount on a
	// network or userspace filesystem the home is not on. Nothing below that directory is opened,
	// so whether the file is there is not known.
	WarnSourceDirElsewhere Code = "source_directory_stored_elsewhere"
)

// Vocabulary names what a table reads and lists, so the shared sentences describe it in the
// table's terms. Each field replaces its placeholder in a sentence template: {row}, {rows},
// {items}, {file}, {files}, {sources} and {unread}.
type Vocabulary struct {
	Row     string // one row the table lists, such as "module row"
	Rows    string // many rows, such as "module rows"
	Items   string // what the rows describe, such as "modules"
	File    string // one source file, such as "module file"
	Files   string // many source files, such as "module files"
	Sources string // the names of the files read in a project, such as "go.mod or go.sum"
	Unread  string // that a project's files were not read, such as "its module files were not read"
}

// sentenceTemplates holds the one sentence each code renders as, with the table's vocabulary
// left as placeholders.
var sentenceTemplates = map[Code]string{
	WarnRosterUnreachable: "osquery could not be reached to list user accounts, so no " +
		"account's projects were inspected",
	WarnRosterQueryFailed: "the osquery users table could not be read, so no account " +
		"could be confirmed or ruled out",
	WarnRosterAccountUnnamed: "the roster returned an account with no username, so it " +
		"could not be attributed or inspected and this account may be it",
	WarnAccountNotInspected: "this account was not inspected; the reason gives the roster's " +
		"explanation",
	WarnHomeUnreadable: "this account's home directory could not be opened, so none of its " +
		"projects are listed",
	WarnAccountsHomeUnusable: "accounts with no usable home directory were not inspected; " +
		"query a specific user to see which",
	WarnAccountNotInRoster: "no account of this name is in the roster osquery returned, " +
		"so nothing was scanned for it: the name may be misspelled, the account may have " +
		"been removed, or it may be one the roster does not enumerate",

	WarnNamedPathNotPublished: "the project_path this query names is not written as " +
		"project_path publishes it, an absolute path with no trailing separator and no . or .. " +
		"component, so no row can match it and nothing was read for it",
	WarnNamedPathOutsideHomes: "the project_path this query names is not inside the home of " +
		"any account this query scanned, so nothing was read for it",
	WarnNamedPathNoRows: "no {row} matches the project_path this query names, which is " +
		"inside this account's home: the directory has no {sources}, or {unread}; " +
		"if a client records the directory as a project, the same query without the " +
		"project_path constraint shows any warning about it",

	WarnBudgetExhaustedPreHome: "the query budget was exhausted before this account was " +
		"scanned, so none of its projects are listed",
	WarnCancelledPreHome: "the query was cancelled before this account was scanned, so none " +
		"of its projects are listed",
	WarnRowLimitPreHome: "the query reached the number of {rows} this table returns " +
		"before this account was scanned, so none of its {items} are listed",
	WarnRowLimitInHome: "the query reached the number of {rows} this table returns part " +
		"way through this account, so some of its {items} are not listed",
	WarnOutputSizePreHome: "the query reached the number of bytes this table returns before " +
		"this account was scanned, so none of its {items} are listed",
	WarnOutputSizeInHome: "the query reached the number of bytes this table returns part way " +
		"through this account, so some of its {items} are not listed",
	WarnBudgetExhaustedInHome: "the query budget was exhausted part way through this " +
		"account, so some of its projects may not be listed",
	WarnCancelledInHome: "the query was cancelled part way through this account, so some " +
		"of its projects may not be listed",

	WarnAppDataUndetermined: "the roaming application data location could not be " +
		"determined for this account, so projects its editors record may not be listed; " +
		"the conventional location was inspected instead",
	WarnAppDataRedirectedOut: "roaming application data for this account is redirected " +
		"outside the profile, which is not inspected, so projects its editors record are " +
		"not listed",

	WarnProjectListUnreadable: "the list of projects this client records could not be " +
		"read, so those projects are not listed",
	WarnProjectListTruncated: "the list of projects this client records was longer than " +
		"this scan will follow, so projects past the limit were not inspected",
	WarnWorkspaceListUnreadable: "an editor's workspace list could not be read, so the " +
		"projects it records are not listed",
	WarnWorkspaceListTruncated: "an editor's workspace list held more entries than this " +
		"scan reads, so projects past the limit are not inspected",
	WarnWorkspaceRecordUnreadable: "workspace records exist and could not be read, so the " +
		"projects they name are not listed",
	WarnWorkspaceRecordMalformed: "workspace records could not be parsed, so the projects " +
		"they name are not listed",
	WarnWorkspaceRecordsOlder: "recorded project records older than the most recently used " +
		"ones this scan reads were not inspected",
	WarnProjectOutsideHome: "recorded projects lie outside this account's home and were " +
		"not inspected",
	WarnProjectRemoteOrigin: "recorded projects are on another host rather than this " +
		"filesystem and were not inspected",
	WarnProjectMalformed: "recorded project locations were not usable absolute paths and " +
		"were not inspected",
	WarnProjectInCloudStorage: "recorded projects are stored with a cloud storage provider " +
		"rather than on this machine's disk and were not read, so nothing was downloaded",
	WarnProjectOnNetworkFS: "recorded projects are on a network filesystem, unlike this " +
		"account's home, and were not read, so nothing was read over the network",
	WarnProjectOnUserspaceFS: "recorded projects are on a filesystem implemented in userspace, " +
		"unlike this account's home, where a read may fetch their contents on demand, and were " +
		"not read",
	WarnSourceUserspaceFS: "a {file} in a recorded project is on a filesystem " +
		"implemented in userspace, where a read may fetch its contents on demand, and was " +
		"not read",
	WarnProjectDirUnreadable: "project directories this account recorded could not be opened, " +
		"so their {files} were not read",
	WarnProjectRefused: "a {file} in a recorded project was refused by a safety check " +
		"rather than being absent, so it exists and was deliberately not read",

	WarnSourceUnreadable: "this {file} could not be read, so what it records is missing " +
		"from this project's rows",
	WarnSourceLinkRefused: "this {file} is a symbolic link this scan did not follow, so what " +
		"it records is missing from this project's rows",
	WarnSourceTooLarge: "this {file} is larger than the limit this scan reads, so what it " +
		"records is missing from this project's rows",
	WarnSourceUnusable: "this {file} could not be parsed, so what it records is missing from " +
		"this project's rows",
	WarnSourceCloudPlaceholder: "the content of this {file} is stored by a cloud storage provider " +
		"and was not read, so its {items} are missing from this project's rows",
	WarnSourceDirElsewhere: "the directory of this {file} is on a network or userspace filesystem, " +
		"unlike this account's home, and was not read, so whether the file is there is not known, and " +
		"anything it records is missing from this project's rows",
}

// Catalogue returns the sentences a table renders: the scan's, in the table's vocabulary, and
// the table's own. A table's sentence for a code the scan also reports replaces the scan's.
func Catalogue(vocabulary Vocabulary, own map[Code]string) map[Code]string {
	replacer := strings.NewReplacer("{row}", vocabulary.Row, "{rows}", vocabulary.Rows,
		"{items}", vocabulary.Items, "{file}", vocabulary.File, "{files}", vocabulary.Files,
		"{sources}", vocabulary.Sources, "{unread}", vocabulary.Unread)
	sentences := make(map[Code]string, len(sentenceTemplates)+len(own))
	for code, template := range sentenceTemplates {
		sentences[code] = replacer.Replace(template)
	}
	for code, sentence := range own {
		sentences[code] = sentence
	}
	return sentences
}

// Warning is one finding: a code, and the closed-set or integer details that qualify it.
type Warning struct {
	Code   Code
	Count  int
	Limit  int64
	Line   int
	Class  fsscan.ErrClass       // which refusal, from fsscan's closed set
	Reason fsscan.OmissionReason // why the roster skipped an account, from fsscan's closed set
	Source devclients.Origin     // which client's project list, from devclients' closed set
}

// Empty reports whether the warning is the zero value, which renders as no warning.
func (w Warning) Empty() bool { return w.Code == "" }

// Render produces the warning column from a catalogue. Every part is a catalogue sentence, an
// integer formatted with strconv, or a value from a closed set declared in this module.
func (w Warning) Render(sentences map[Code]string) string {
	if w.Empty() {
		return ""
	}
	sentence, known := sentences[w.Code]
	if !known {
		return "unclassified finding (" + string(w.Code) + ")"
	}
	var details []string
	if w.Count > 0 {
		details = append(details, "count="+strconv.Itoa(w.Count))
	}
	if w.Limit > 0 {
		details = append(details, "limit="+strconv.FormatInt(w.Limit, 10))
	}
	if w.Line > 0 {
		details = append(details, "line="+strconv.Itoa(w.Line))
	}
	if w.Class != "" && w.Class != fsscan.ClassNone {
		details = append(details, "reason="+string(w.Class))
	}
	if w.Reason != "" {
		details = append(details, "reason="+string(w.Reason))
	}
	if w.Source != "" {
		details = append(details, "source="+string(w.Source))
	}
	if len(details) == 0 {
		return sentence
	}
	return sentence + " [" + strings.Join(details, "; ") + "]"
}
