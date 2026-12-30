// Package js_packages implements the js_packages table: one row per artifact a
// project on this host pins in an npm, pnpm, Yarn or Bun lockfile at its root, one per package the
// install record of npm, pnpm or Yarn Berry in the project lists, and one for the package manager
// the project's package.json pins for Corepack, and one per package manager version Corepack
// downloaded into the account's home.
//
// It is an inventory of the dependency lockfiles and install records the JavaScript package
// managers write. It does not resolve packages or contact a registry, and its integrity records
// are what the file states, not a verification of any installed content. Core osquery's
// npm_packages table reads the package.json of what is installed under a node_modules directory,
// while this table reads what a project's lockfile pins, which exists before an install and after
// the node_modules directory is gone, and what the package manager recorded at its last install.
//
// A lockfile row establishes what a lockfile states, not what is installed: a lockfile can lag
// package.json, a project can be installed from another lockfile, and a package can be pinned and
// not present. An installed row establishes what the last install by that package manager
// recorded, which another tool changing node_modules afterwards can leave stale. A row is
// therefore a candidate for a package advisory, rather than proof that the version is in use.
// Confirm it by reading files, as a package manager command can run code the project chooses.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the npm package name, version, host or integrity grammar, the account's name and
// identifiers as osquery's users table reports them, or the project path. The fetch location in
// a lockfile is reported as a kind and a host only, so its userinfo, path, query and fragment
// never reach a column. A query, a password, a user name other than git or a known credential
// format in a location is counted as a dropped value. The project path is the
// one value with no grammar, because a user names their directories. It is redacted for known
// token formats and credential-named assignments and must be absolute, clean and inside the home
// it was found in, or it is emptied. A directory a user names after an opaque secret still
// reaches the column, which the table README states. A value containing a known credential
// format is dropped at parse time. The warning rows about a path a project_path constraint names
// contain that path as the query wrote it: the query writer's text, not a byte a scanned account
// chose.
package js_packages

import (
	"context"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// JSPackagesColumns returns the table schema. The columns run in the order go_modules
// uses: the package, how the lockfile records the project's dependence on it, where it is fetched
// from, whether it was patched and whether it runs an install script, the kind of record and the
// file it comes from, the project and user it was found for, what the lockfile records to verify
// it, and whether the project's listing is complete.
//
// The scan narrows by project_path and user, so they have IndexColumn. OptimizedColumn alone keeps
// osquery from indexing every other column, as --extensions_default_index does one with no
// options: an index on a column the scan does not narrow by costs one full scan per value in an
// IN list.
func JSPackagesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("package_name", table.OptimizedColumn()),
		table.TextColumn("version", table.OptimizedColumn()),
		// direct_root when the project root's manifest declares the package, direct_workspace
		// when only a workspace member does, indirect when the lockfile records the
		// declarations and it is neither, and empty when the file cannot say (npm version 1, Yarn
		// Classic, npm's hidden lockfile, .yarn-state.yml).
		table.TextColumn("relationship", table.OptimizedColumn()),
		// prod, dev, optional or peer where the file records it, config for a pnpm
		// configDependencies package and package_manager for the pnpm version a project pins and
		// its dependencies, both from the document pnpm 11 writes before the lockfile, and for the
		// package manager package.json pins for Corepack, otherwise empty.
		table.TextColumn("dependency_type", table.OptimizedColumn()),
		// remote (http or https), git or local, and the host the file fetches the package
		// from when it records one.
		table.TextColumn("resolved_kind", table.OptimizedColumn()),
		table.TextColumn("resolved_host", table.OptimizedColumn()),
		// 1 when the package manager applied a patch to the package after fetching it, one the
		// install stops for when it fails, so the code on disk can differ: a Yarn Berry `patch:`
		// locator, a pnpm `(patch_hash=...)` or `patched: true`, or an entry of Bun's
		// patchedDependencies. resolved_kind and resolved_host still name where the unpatched
		// bytes came from. 0 when the file records no patch for the package, and NULL when it
		// cannot say: any npm `patched` record, since no npm file shows it applied, any pnpm 9.0
		// hash, a Yarn patch whose every patch file is optional, as Yarn's builtin compatibility
		// patches are, which Yarn skips when it fails to apply, or whose files the Yarn majors
		// that may have written the file read differently, a pnpm package whose snapshots or peer
		// groups name different hashes, a pnpm 9.0 package with no snapshot of its own and no peer
		// group in another snapshot key naming its hash, or a record cap stopping the read.
		table.IntegerColumn("patched", table.OptimizedColumn()),
		// 1 when the file marks the package as running an install script (npm version 2 to 4
		// and Bun's hasInstallScript, pnpm's requiresBuild before lockfile version 9.0), 0 when the
		// format records that mark and the package lacks it, and NULL when the format does not
		// record it (npm version 1, pnpm 9.0, Yarn, Plug'n'Play): an INTEGER column osquery has no
		// value for is NULL, never an empty string. A Bun package is 1 or NULL, because Bun 1.1.39
		// through 1.4.3 never write hasInstallScript.
		table.IntegerColumn("has_install_script", table.OptimizedColumn()),
		// What the row's package record comes from: lockfile, for a package a lockfile pins,
		// installed, for a package an install record lists as installed by the last install of
		// its package manager or a package manager version Corepack downloaded, or manifest, for the package manager a project's package.json pins
		// for Corepack. Every package row has one and every diagnostic row is empty.
		table.TextColumn("source", table.OptimizedColumn()),
		// The lockfile or install record the row came from, and the format version it declares.
		table.TextColumn("source_file", table.OptimizedColumn()),
		table.TextColumn("lockfile_version", table.OptimizedColumn()),
		// Not OptimizedColumn: osquery 5.14 through 5.24.0 drops an optimized IN list when it
		// rescans the table (osquery#9230), so rows about a value the query names would be missing.
		table.TextColumn("project_path", table.IndexColumn()),
		table.TextColumn("user", table.IndexColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share,
		// while user_id is the whole SID.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id", table.OptimizedColumn()),
		// 1 when the file has an integrity record for the package, and the record, as
		// `<algorithm>-<base64 digest>`. recorded = 1 with an empty integrity is a record this
		// table does not report, such as Yarn Berry's cache checksum.
		table.IntegerColumn("integrity_recorded", table.OptimizedColumn()),
		table.TextColumn("integrity", table.OptimizedColumn()),
		// 1 when the lockfile or install record the row comes from was read in full with nothing
		// left out, such as an entry dropped or a value not reported, and the scan of its project
		// was not stopped partway. The project's other files do not affect it, apart
		// from two: pnpm's lock.yaml rows read 0 when node_modules/.modules.yaml is missing or not
		// read in full, and .pnp.data.json rows read 0 when a .pnp.cjs beside it was not read or
		// does not parse. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete", table.OptimizedColumn()),
		table.TextColumn("warning", table.OptimizedColumn()),
	}
}

// JSPackagesGenerate generates the table's rows.
func JSPackagesGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext,
		utils.SocketClienter(socketPath))
}

// generate is JSPackagesGenerate with the osquery client injected, so tests drive it
// through a mock. main.go registers the table through utils.RecoverPanics, so a panic here
// becomes an error for the query rather than ending the extension process.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	found := scanner.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// The closed sets checked before a row is reported: the file a warning or a row is about, and the
// relationship, dependency_type, resolved_kind, patched and has_install_script columns. Every value comes
// from a constant in this package, and the check makes that a fact rather than a claim.
var (
	allowedLockfiles = map[string]struct{}{packageLockFile: {}, shrinkwrapFile: {},
		pnpmLockFile: {}, yarnLockFile: {}, bunLockFile: {}}
	allowedInstallRecords = map[string]struct{}{npmHiddenLockFile: {}, pnpmInstalledLockFile: {},
		yarnStateFile: {}, pnpDataFile: {}, pnpScriptFile: {}, corepackMarkerFile: {}}
	allowedManifests = map[string]struct{}{manifestFile: {}}
	// pnpm's .modules.yaml lists no packages, and a finding about it names it.
	allowedSourceFiles = unionOf(allowedLockfiles, allowedInstallRecords, allowedManifests,
		map[string]struct{}{pnpmModulesFile: {}})
	allowedRelationships = map[string]struct{}{relationshipDirectRoot: {},
		relationshipDirectWorkspace: {}, relationshipIndirect: {}}
	allowedDependencyTypes = map[string]struct{}{dependencyTypeProd: {}, dependencyTypeDev: {},
		dependencyTypeOptional: {}, dependencyTypePeer: {}, dependencyTypeConfig: {},
		dependencyTypePackageManager: {}}
	allowedKinds          = map[string]struct{}{kindRemote: {}, kindGit: {}, kindLocal: {}}
	allowedPatched        = map[string]struct{}{patchedYes: {}, patchedNo: {}}
	allowedInstallScripts = map[string]struct{}{installScriptYes: {}, installScriptNo: {}}
)

// The source column's values: a package a lockfile pins, one an install record lists, and the
// package manager a project's package.json pins.
const (
	sourceLockfile  = "lockfile"
	sourceInstalled = "installed"
	sourceManifest  = "manifest"
)

// unionOf returns a set with the members of each of sets.
func unionOf(sets ...map[string]struct{}) map[string]struct{} {
	union := make(map[string]struct{})
	for _, set := range sets {
		for member := range set {
			union[member] = struct{}{}
		}
	}
	return union
}

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each package column is checked again against its grammar, which the parser already
	// applied, so its form is a fact at the point the row is reported. The columns every table of
	// this kind shares follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	entry := r.Entry
	published["package_name"], published["version"] = "", ""
	if validName(entry.Name) && validVersion(entry.Version) {
		published["package_name"], published["version"] = entry.Name, entry.Version
	}
	published["relationship"] = projectscan.ClosedValue(entry.Relationship, allowedRelationships)
	published["dependency_type"] = projectscan.ClosedValue(entry.DependencyType,
		allowedDependencyTypes)
	published["source_file"] = projectscan.ClosedValue(entry.SourceFile, allowedSourceFiles)
	published["source"] = ""
	if _, lockfile := allowedLockfiles[published["source_file"]]; lockfile {
		published["source"] = sourceLockfile
	}
	if _, installed := allowedInstallRecords[published["source_file"]]; installed {
		published["source"] = sourceInstalled
	}
	if _, manifest := allowedManifests[published["source_file"]]; manifest {
		published["source"] = sourceManifest
	}
	published["lockfile_version"] = ""
	if validLockfileVersion(entry.LockfileVersion) {
		published["lockfile_version"] = entry.LockfileVersion
	}
	published["resolved_kind"] = projectscan.ClosedValue(entry.Kind, allowedKinds)
	published["resolved_host"] = ""
	// The getaddrinfo rule keeps every host the URL rule keeps, and the collector already applied
	// the rule the location's scheme calls for.
	if validHost(entry.Host, false) {
		published["resolved_host"] = entry.Host
	}
	published["patched"] = projectscan.ClosedValue(entry.Patched, allowedPatched)
	published["has_install_script"] = projectscan.ClosedValue(entry.InstallScript,
		allowedInstallScripts)
	published["integrity_recorded"] = utils.BoolToIntString(entry.IntegrityRecorded)
	published["integrity"] = ""
	if validIntegrity(entry.Integrity) {
		published["integrity"] = entry.Integrity
	}
	return published
}
