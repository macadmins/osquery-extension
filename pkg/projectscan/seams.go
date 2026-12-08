package projectscan

import (
	"os"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// Seams are the storage checks a scan makes, as values so tests can substitute them: a network
// mount and a cloud placeholder cannot be created in a test. Where a project's content is stored
// decides whether a table reads it. A project stored with a cloud storage provider, or on a
// network filesystem, is inventoried where it is stored, so it is counted and not read.
type Seams struct {
	UnderCloudStorage func(rel string) bool
	ProbeProject      func(home, rel string) error
	// RoamingAppDataFor reads an account's registry hive on Windows. Tests use temporary homes
	// with no hive, so they substitute it.
	RoamingAppDataFor func(id, path string) (string, bool, bool)
	// CloudPlaceholder is nil in production, which selects fsscan.IsCloudPlaceholder.
	CloudPlaceholder func(*os.File) (bool, error)
}

// DefaultSeams returns the production checks.
func DefaultSeams() Seams {
	return Seams{
		UnderCloudStorage: fsscan.UnderCloudStorage,
		ProbeProject:      fsscan.ProbeProjectDir,
		RoamingAppDataFor: fsscan.RoamingAppDataFor,
	}
}

// ReadOpts is the one place the read refusals are chosen, so a read site cannot opt out.
// Hard links are refused because a hard link to another user's file passes every path check.
// owner is the account whose home is read: its uid on POSIX and its whole SID on Windows. A file
// owned by another account is refused, and one owned by root, SYSTEM or Administrators is read;
// see fsscan.ReadOpts.OwnerUID.
func (seams Seams) ReadOpts(maxSize int64, owner string) fsscan.ReadOpts {
	return fsscan.ReadOpts{MaxSize: maxSize, OwnerUID: owner, RefuseHardLinks: true,
		CloudPlaceholder: seams.CloudPlaceholder}
}

// LinkChecks hands fsscan the storage checks a link target's directory passes: the same ones,
// and the same test seams, a recorded project's directory passes.
func (seams Seams) LinkChecks() fsscan.LinkChecks {
	return fsscan.LinkChecks{UnderCloudStorage: seams.UnderCloudStorage, ProbeDir: seams.ProbeProject}
}

// seams returns the checks the scanner uses.
func (scan Scanner[E, P, F]) seams() Seams {
	if scan.Seams == nil {
		return DefaultSeams()
	}
	return scan.Seams()
}
