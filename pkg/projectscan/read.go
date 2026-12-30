package projectscan

import (
	"os"
	"path/filepath"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// sourceFile is what one source file in a project yielded: what the table's parser kept of it,
// and a diagnostic row for each finding about it.
type sourceFile[F any] struct {
	value    F
	findings []Warning
	// cloudStored is set when the file's content is held by a cloud storage provider rather
	// than on this disk. The project is then counted and not listed.
	cloudStored bool
	// linkRefused is set when the file is a symbolic link that linkTarget did not follow, or
	// that names another link. On its own that is silent, like a project behind a symlink;
	// beside a readable other file it is a finding, because that file's rows would otherwise
	// read as complete.
	linkRefused bool
	// present is set when the file was read, whether or not it held an entry, so a refused
	// sibling is reported beside an empty file too.
	present bool
}

// sourceDirs decides which directories between one project's root and its source files are read,
// such as node_modules and node_modules/.pnpm above node_modules/.pnpm/lock.yaml. Each can be a
// mount the project's root is not on, so it gets the storage checks the root gets, once per
// project, before anything in it is opened.
type sourceDirs struct {
	project     string                 // the project, relative to the home
	homeStorage fsscan.ErrClass        // where the home is stored
	probed      map[string]error       // what each directory's probe returned, by its path in the project
	probe       func(rel string) error // probes a directory, relative to the home
	proceed     func() bool            // reports whether the time budget and the query allow another step
}

// check returns false when the budget stopped the scan before file, a path relative to the project
// root, could be opened, and otherwise why a directory above file is not read, or nil when file can
// be opened. The budget is checked before every file, and again after each probe, because a probe
// can stall on a mount.
//
// A directory on a network or userspace filesystem is read when the home is on that kind of
// filesystem too, as a project is. Nothing in any other directory whose probe returned an error is
// opened: it is absent, is a symbolic link or not a directory, or its storage is undecided. What a
// probe found is kept even when it used up the budget, and the next file stops the scan.
func (dirs sourceDirs) check(file string) (proceed bool, unread error) {
	if !dirs.proceed() {
		return false, nil
	}
	for index := range len(file) {
		if !os.IsPathSeparator(file[index]) {
			continue
		}
		dir := file[:index]
		found, known := dirs.probed[dir]
		if !known {
			found = dirs.probe(filepath.Join(dirs.project, dir))
			dirs.probed[dir] = found
		}
		if class := fsscan.ClassifyError(found); class != fsscan.ClassNone && class != dirs.homeStorage {
			return true, found
		}
		if !known && !dirs.proceed() {
			return false, nil
		}
	}
	return true, nil
}

// unreadDir is what a source file yields when sourceDirs found a directory above it that is not
// read: what readSource would, without opening the directory again. Below one that is absent, or is
// not a directory, the file is absent, and one that is a symbolic link is refused.
func (scan Scanner[E, P, F]) unreadDir(err error) sourceFile[F] {
	if fsscan.IsNotDirectory(err) {
		return sourceFile[F]{}
	}
	switch class := fsscan.ClassifyError(err); class {
	case fsscan.ClassAbsent:
		return sourceFile[F]{}
	case fsscan.ClassRefusedPath:
		return sourceFile[F]{linkRefused: true}
	case fsscan.ClassCloudPlaceholder:
		return sourceFile[F]{cloudStored: true}
	case fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
		return sourceFile[F]{findings: []Warning{{Code: WarnSourceDirElsewhere, Class: class}}}
	}
	w, _ := ReadFailure(err, scan.MaxFileSize)
	return sourceFile[F]{findings: []Warning{w}}
}

// readSource reads and parses one source file in a project. file is a path relative to the
// project root, such as package-lock.json or node_modules/.package-lock.json, and every component
// of it is opened with symlinks refused.
//
// A file that is absent yields nothing. That is the common case -- most recorded projects do not
// have the file, and a project list records directories that have since been deleted -- and a
// row for each would bury everything else. A symbolic link is followed one hop when
// fsscan.ReadLinkTarget accepts its target, which is then read with every check a source file
// gets, so a dangling link is absent, a hard-linked target is refused, and an oversized target
// is too large. A link it does not follow keeps the refusal, whatever the target is, and the
// project itself is local, so its other file is still listed. Only the last component is
// followed: the link is read in the directory that contains it, and a symlinked directory on the
// way, such as a node_modules that is a link, keeps the refusal.
func (scan Scanner[E, P, F]) readSource(home, owner string, homeStorage fsscan.ErrClass,
	project devclients.Project, file string) sourceFile[F] {
	seams := scan.seams()
	data, err := fsscan.ReadProjectFile(home, project.Rel, file,
		seams.ReadOpts(scan.MaxFileSize, owner))
	// A component on the way that is a regular file, such as a file named node_modules, means the
	// path cannot exist, so the source is absent.
	if fsscan.IsNotDirectory(err) {
		return sourceFile[F]{}
	}
	if fsscan.ClassifyError(err) == fsscan.ClassRefusedPath {
		linkDir := filepath.Join(project.Rel, filepath.Dir(file))
		data, err = fsscan.ReadLinkTarget(home, homeStorage, linkDir, filepath.Base(file),
			seams.ReadOpts(scan.MaxFileSize, owner), seams.LinkChecks(), err)
	}
	if err != nil {
		switch fsscan.ClassifyError(err) {
		case fsscan.ClassCloudPlaceholder:
			return sourceFile[F]{cloudStored: true}
		case fsscan.ClassRefusedPath:
			return sourceFile[F]{linkRefused: true}
		}
		w, report := ReadFailure(err, scan.MaxFileSize)
		if !report {
			return sourceFile[F]{}
		}
		return sourceFile[F]{findings: []Warning{w}}
	}
	parsed := scan.Parse(file, data)
	if parsed.Unusable {
		findings := parsed.Findings
		if len(findings) == 0 {
			// A parser that refuses a file without saying why still leaves the listing short, so
			// the file is not taken as absent and a sibling file's rows are not marked complete.
			findings = []Warning{{Code: WarnSourceUnusable}}
		}
		return sourceFile[F]{findings: findings}
	}
	return sourceFile[F]{value: parsed.Value, findings: parsed.Findings, present: true}
}

// ReadFailure classifies a failed read of a source file, or reports that there is nothing to
// say. Absence is silent; readSource handles a cloud placeholder and a symlink it did not
// follow before this. A userspace filesystem and a refused hard link are each a file that exists
// and was deliberately not read, which leaves the project's listing short. Anything else is a
// failure to read one file. maxSize is the limit a too-large file exceeded.
func ReadFailure(err error, maxSize int64) (Warning, bool) {
	switch class := fsscan.ClassifyError(err); class {
	case fsscan.ClassNone, fsscan.ClassAbsent, fsscan.ClassRefusedPath:
		return Warning{}, false
	case fsscan.ClassUserspaceFilesystem:
		return Warning{Code: WarnSourceUserspaceFS, Count: 1}, true
	case fsscan.ClassHardLink, fsscan.ClassOwnerMismatch:
		return Warning{Code: WarnProjectRefused, Class: class}, true
	case fsscan.ClassTooLarge:
		return Warning{Code: WarnSourceTooLarge, Limit: maxSize}, true
	default:
		return Warning{Code: WarnSourceUnreadable, Class: class}, true
	}
}
