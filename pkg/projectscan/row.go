package projectscan

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/redact"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// Entry is what one listed row of a table describes, such as a module version or a provider
// lock. The zero value is the entry of a diagnostic row.
type Entry interface {
	// Listed reports whether the entry describes something, as opposed to being the zero value.
	// Rows that are not listed report a finding, and count against neither output cap.
	Listed() bool
}

// Row is one listed entry, or one diagnostic, before publication. Entry is the table's own
// per-row data. Project is the table's data about the project as a whole, repeated on each of its
// rows. SourceFile is set on a diagnostic row about one source file, and is reported as a prefix
// of its warning. On a listed row it is the file the row comes from: the scan does not report it,
// a table's Publish may, and a Scanner with CompletePerSource needs it set to decide the row's
// ScanComplete.
type Row[E Entry, P any] struct {
	User        string
	UID         string
	UserID      string
	Home        string
	ProjectPath string
	SourceFile  string
	// NamedPath marks a row whose ProjectPath is a path a project_path constraint named, which
	// is published as the query wrote it.
	NamedPath    bool
	Project      P
	Entry        E
	ScanComplete bool
	// Incomplete is set by Build on a row it knows is short whatever its own file's findings say,
	// such as a row whose listing depends on another file that could not be used. The scan then
	// reports the row incomplete.
	Incomplete bool
	Warning    Warning
}

// Filters returns the sets of names a query's `user =` and `project_path =` constraints name,
// or nil for a column the query does not constrain to equality.
func Filters(queryContext table.QueryContext) (userFilter, pathFilter map[string]struct{}) {
	userFilter = utils.EqualityConstraints(queryContext, "user")
	// `user = ''` selects the rows that belong to no account, which only a full scan produces.
	if _, wantsAccountlessRows := userFilter[""]; wantsAccountlessRows {
		userFilter = nil
	}
	pathFilter = utils.EqualityConstraints(queryContext, "project_path")
	// `project_path = ''` selects the user rows, which only a full scan produces.
	if _, wantsUserRows := pathFilter[""]; wantsUserRows {
		pathFilter = nil
	}
	return userFilter, pathFilter
}

// PublishBase renders the columns every table of this kind shares: user, uid, user_id,
// project_path, scan_complete and warning. A table adds its own columns to the result.
// sentences is the table's catalogue, and allowedSources the names of the files a warning can be
// about.
func PublishBase[E Entry, P any](r Row[E, P], sentences map[Code]string,
	allowedSources map[string]struct{}) map[string]string {
	userID, _ := utils.PublishedUserID(r.UserID)
	return map[string]string{
		// `user` is not constrained. osquery supplies it, it is the join key, and a grammar
		// here would break the column every realistic query filters on.
		"user":          r.User,
		"uid":           utils.PublishedUID(r.UID),
		"user_id":       userID,
		"project_path":  PublishedProjectPath(r),
		"scan_complete": utils.BoolToIntString(r.ScanComplete),
		"warning":       publishedWarning(r, sentences, allowedSources),
	}
}

// PublishedProjectPath is the project_path column of a row: a path a project_path constraint
// named, as the query wrote it, or a discovered path under PublishedPath's rule. A named path is
// the query writer's own text, not a byte any scanned account chose.
func PublishedProjectPath[E Entry, P any](r Row[E, P]) string {
	if r.NamedPath {
		return r.ProjectPath
	}
	return PublishedPath(r.ProjectPath, r.Home)
}

// namedPathForm reports whether a path a project_path constraint names is in the form
// project_path publishes -- absolute and clean -- and whether redaction would change it. A path
// that fails either test cannot equal any published project_path.
func namedPathForm(path string) (publishedForm, redacted bool) {
	// On Windows project_path never starts with two separators: a drive path recorded with a
	// `\\?\` or `\\.\` prefix is published without it, and a UNC path is never read.
	doubleSeparator := runtime.GOOS == "windows" &&
		(strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//"))
	publishedForm = filepath.IsAbs(path) && filepath.Clean(path) == path && !doubleSeparator
	return publishedForm, redact.Secret(redact.Path(path)) != path
}

// PublishedPath applies the project path's rule: redacted, and emptied unless it is absolute,
// already clean, and inside the home it was found in. A directory-name grammar is impossible
// because users name their directories; these are the ways the column could be wrong rather
// than merely unwelcome.
func PublishedPath(path, home string) string {
	if path == "" {
		return ""
	}
	if home == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ""
	}
	rel, err := filepath.Rel(home, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return redact.Secret(redact.Path(path))
}

// publishedWarning renders a diagnostic row's warning. A finding about one source file is
// prefixed with that file's name and a colon, such as "go.sum: ", so a query can select the
// findings about one file with `warning LIKE 'go.sum:%'`. The name comes from a closed set.
func publishedWarning[E Entry, P any](r Row[E, P], sentences map[Code]string,
	allowedSources map[string]struct{}) string {
	rendered := r.Warning.Render(sentences)
	file := ClosedValue(r.SourceFile, allowedSources)
	if rendered == "" || file == "" {
		return rendered
	}
	return file + ": " + rendered
}

// ClosedValue returns value if it is in allowed, and "" otherwise.
func ClosedValue(value string, allowed map[string]struct{}) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return ""
}
