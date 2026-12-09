package js_packages

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // only the digest length of a recorded sha1 integrity is checked
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// lockEntry is one package a lockfile pins or an install record lists: the name and version the
// file records, where it is fetched from, its integrity record, and what the file says about how
// the project depends on it. A row from a lockfile establishes what the lockfile states, not what
// is installed in node_modules, and a row from an install record what the last install by that
// package manager recorded.
type lockEntry struct {
	Name    string
	Version string
	// SourceFile is the lockfile or install record the entry came from, and LockfileVersion the
	// format version it declares, such as "3" for npm, "9.0" for pnpm or "8" for Yarn Berry.
	SourceFile      string
	LockfileVersion string
	// Relationship is direct_root when the project root's own manifest, as the lockfile records
	// it, declares the package, direct_workspace when only a workspace member declares it,
	// indirect when the lockfile records the declarations and this is not one, and empty when
	// the lockfile cannot say.
	Relationship string
	// DependencyType is prod, dev, optional or peer where the lockfile records it, and empty
	// otherwise.
	DependencyType string
	// Kind is remote for a package fetched over http or https, git, or local for a file, link
	// or portal. Host is the host of the fetch URL when the lockfile records one, with a port
	// when it has one. It is not set for a local kind.
	Kind string
	Host string
	// IntegrityRecorded is true when the lockfile has an integrity record for the entry,
	// whether or not it is in a form this table reports. Integrity is the record in the form
	// `<algorithm>-<base64 digest>`.
	IntegrityRecorded bool
	Integrity         string
	// InstallScript is installScriptYes when the lockfile marks the package as running an install
	// script, installScriptNo when the format records that mark and the package lacks it, and empty
	// when the format does not record it, which the INTEGER column reports as NULL.
	InstallScript string
	// pnpmKeys are the dependency paths of a pnpm entry's snapshots, without a leading `/`, which
	// node_modules/.modules.yaml's skipped list can name, and pnpmBases the `packages:` keys, without
	// a leading `/`, of an entry whose snapshots the file does not list. A version 9
	// entry's snapshots are not copied into it: pnpmSnapshotBases has its `packages:` key, as
	// pnpmSkipKey writes it, whose snapshots the result's PnpmSnapshots lists once for every entry
	// of that key. A merged entry has those of every entry merged into it.
	pnpmKeys, pnpmBases, pnpmSnapshotBases []string
}

// Listed reports whether the entry names a package, which a diagnostic row's does not.
func (entry lockEntry) Listed() bool { return entry.Name != "" }

// parseResult is what one lockfile or install record yielded.
type parseResult struct {
	Entries []lockEntry

	// Dropped counts entries that are not listed. An entry is dropped when its name or version is
	// outside its grammar, longer than this table reports, or contains a known credential format,
	// when it has no version, when it is not structured as the format writes an entry, such as a
	// Bun `packages` value that is not an array with an identifier string first, or when it is
	// nested deeper than maxNestingDepth.
	Dropped int
	// DroppedValues counts values that fail their check where the package is still listed: a
	// resolved location, in whole or in the part that was left out, and an integrity record. Each
	// is counted once per listed entry, so a merged or truncated occurrence adds nothing.
	DroppedValues int
	// Truncated is true when the file has more artifacts than maxEntriesPerFile or more records
	// or declared names than maxRecordsPerFile, and RecordCapReached is true for the second.
	Truncated        bool
	RecordCapReached bool
	// WorkspaceLimit is the bound on npm workspace patterns that kept a pattern out or a match
	// from being made, maxWorkspaceGlobs or maxWorkspaceMatchWork, or 0. A path not matched is
	// not a workspace member, so a member can be listed as a package.
	WorkspaceLimit int64
	// KeyLimit is maxYarnClassicKeys when a Yarn Classic file has more descriptors than are kept as
	// keys, so an entry a later one replaces can be listed, or 0.
	KeyLimit int64
	// ErrorLine is the line of the first syntax error, or 0 when it is not known. It is set
	// only with Malformed.
	ErrorLine int
	// Malformed is true when the file is not a lockfile this parser reads. Nothing is listed
	// from it, because a recovered fragment of a broken file can pair one package's name with
	// another's version. Unsupported is true when the file declares a format version this
	// parser does not read, and nothing is listed from it either.
	Malformed   bool
	Unsupported bool
	// Present is true for a file that was read and parsed, whether or not it listed an entry.
	// PnpSplitLoader is true for a .pnp.cjs that embeds no state and loads .pnp.data.json.
	Present        bool
	PnpSplitLoader bool
	// Noted is set by the scan for a file it has a finding about, so a file with Noted and not
	// Present is there but was not read or not usable, and an absent file has neither.
	Noted bool
	// Skipped is, for node_modules/.modules.yaml, the name and version of each package pnpm
	// skipped, keyed as name + "\x00" + version, SkippedKeys maps its dependency path without a
	// leading `/` to that name and version, or to "" for a path with no version.
	Skipped     map[string]bool
	SkippedKeys map[string]string
	// PnpmSnapshots are, for a version 9 pnpm file, the snapshot keys without a leading `/` by the
	// `packages:` key they belong to, as pnpmSkipKey writes it, and PnpmSnapshotsPartial is set
	// when the file has more snapshots than are kept, so an entry's list can lack some.
	PnpmSnapshots        map[string][]string
	PnpmSnapshotsPartial bool
}

// maxEntriesPerFile bounds the artifacts, and so the rows, one lockfile contributes, so a file's
// row count and memory do not grow with whatever a user writes into it. A large monorepo's
// lockfile has a few thousand packages.
const maxEntriesPerFile = 10000

// maxRecordsPerFile bounds the raw records a parser reads from one file, before any is checked,
// merged or dropped, so the memory a parse takes does not grow with a file of tiny or rejected
// records. It counts package records and, separately, declared names: the dependency names a
// project or workspace entry declares and the descriptors a Yarn header lists. A real file
// records a package several times, as npm writes it under each node_modules directory that has it
// and pnpm once per peer variant, so four times maxEntriesPerFile leaves room for a file at the
// entry cap, and a file past it keeps what was read and reports Truncated.
const maxRecordsPerFile = 4 * maxEntriesPerFile

// recordBudget counts the raw records and declared names a parser has read from one file.
type recordBudget struct {
	records, names int
	// recordsSpent is set when a record past maxRecordsPerFile was refused, and namesSpent when a
	// name was. A loop over records stops on recordsSpent and one over names on namesSpent, and
	// either marks the result truncated.
	recordsSpent, namesSpent bool
}

// record reports whether one more package record may be read.
func (budget *recordBudget) record() bool {
	if budget.records >= maxRecordsPerFile {
		budget.recordsSpent = true
		return false
	}
	budget.records++
	return true
}

// mark records in result that the file had more records or names than were read.
func (budget *recordBudget) mark(result *parseResult) {
	if budget.recordsSpent || budget.namesSpent {
		result.Truncated, result.RecordCapReached = true, true
	}
}

// name reports whether one more declared name may be kept.
func (budget *recordBudget) name() bool {
	if budget.names >= maxRecordsPerFile {
		budget.namesSpent = true
		return false
	}
	budget.names++
	return true
}

// The caps on reported values. The grammars set no length limit, and each value is repeated on
// a row, so without a bound a value near the file size cap becomes gigabytes of output. A value
// over a cap is dropped and counted like one outside the grammar, never truncated, so nothing
// reported differs from what the file states. npm limits a package name to 214 bytes, and real
// versions are under 40. A fetch location is reported as its host and kind only.
const (
	maxNameLen      = 214
	maxVersionLen   = 128
	maxResolvedLen  = 2048
	maxHostLen      = 253
	maxIntegrityLen = 128
	maxNestingDepth = 32
	// maxJSONDepth bounds the objects and arrays a JSON lockfile nests, checked before it is
	// decoded. npm version 2 and 3 and Bun nest about six deep. npm version 1 nests two levels per
	// package level, and its walk lists maxNestingDepth package levels, so this leaves room for
	// those and refuses a file nested far past anything a package manager writes.
	maxJSONDepth = 4 * maxNestingDepth
)

// The values of the closed-set columns.
const (
	relationshipDirectRoot      = "direct_root"
	relationshipDirectWorkspace = "direct_workspace"
	relationshipIndirect        = "indirect"

	dependencyTypeProd     = "prod"
	dependencyTypeDev      = "dev"
	dependencyTypeOptional = "optional"
	dependencyTypePeer     = "peer"
	// dependencyTypeConfig and dependencyTypePackageManager are the packages of the document pnpm
	// 11 writes before the lockfile: its configDependencies and their dependencies, and the pnpm
	// version the project pins and its dependencies.
	dependencyTypeConfig         = "config"
	dependencyTypePackageManager = "package_manager"

	kindRemote = "remote"
	kindGit    = "git"
	kindLocal  = "local"

	installScriptYes = "1"
	installScriptNo  = "0"
)

// preReleaseIdentifier is one identifier of a version's pre-release: a number with no leading
// zero, or a run of digits, letters and hyphens with at least one letter or hyphen.
const preReleaseIdentifier = `(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`

// The grammars of the reported values. They are narrower than what the package managers
// accept, so free text cannot reach a column: a value they would accept and these refuse is
// dropped and counted, never reported altered.
var (
	// An npm package name: an optional scope and a name, in the characters npm allows in a
	// registry name today and legacy upper-case letters.
	nameRe = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	// A semantic version, with an optional pre-release and build metadata. A numeric pre-release
	// identifier has no leading zero, as SemVer and npm's semver require, and a build identifier
	// may have one.
	versionRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(-` + preReleaseIdentifier + `(\.` + preReleaseIdentifier + `)*)?` +
		`(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	// A DNS name in lowercase or an IPv4 address, with an optional port. An IPv6 literal is not a
	// host this table reports, and a host in another case is dropped rather than lowercased.
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// The format version a lockfile declares: one or two numbers.
	lockfileVersionRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3})?$`)
	// scp-like git addresses: git@host:owner/repo.
	scpRe = regexp.MustCompile(`^git@([A-Za-z0-9.-]+):[^/]`)
)

// credentialFree reports whether no value contains a known credential format. The grammars admit
// letters, digits and a few punctuation marks, which a token is made of, and the parser never
// resolves a value, so the grammar alone does not keep a token out. The check uses only the
// formats ordinary names do not share (redact.ContainsDistinctiveToken). A value that matches is
// dropped and counted, never reported rewritten.
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// validName reports whether a package name can be reported. The length check runs first, so
// the grammar and credential checks never scan an oversized value.
func validName(name string) bool {
	return len(name) <= maxNameLen && nameRe.MatchString(name) && credentialFree(name)
}

// validVersion reports whether a package version can be reported. The semver library npm uses
// refuses a part larger than JavaScript's largest safe integer, and every part must at least fit
// a uint64, so a longer run of digits is dropped rather than reported.
func validVersion(version string) bool {
	if len(version) > maxVersionLen || !credentialFree(version) {
		return false
	}
	match := versionRe.FindStringSubmatch(version)
	if match == nil {
		return false
	}
	for _, part := range match[1:4] {
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return false
		}
	}
	return true
}

// validHost reports whether a fetch host can be reported: hostRe's characters, each dot-separated
// label 1 to 63 characters with a letter or digit at both ends, as a DNS name has, and a port, when
// there is one, from 1 to 65535.
func validHost(host string) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	for rest := name; ; {
		var label string
		label, rest, _ = strings.Cut(rest, ".")
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if rest == "" {
			return true
		}
	}
}

// validLockfileVersion reports whether a declared format version can be reported.
func validLockfileVersion(version string) bool {
	return lockfileVersionRe.MatchString(version) && credentialFree(version)
}

// integrityDigestSizes are the digest lengths of the algorithms a lockfile's integrity record,
// a subresource integrity string, can name.
var integrityDigestSizes = map[string]int{
	"sha1": sha1.Size, "sha256": sha256.Size, "sha384": sha512.Size384, "sha512": sha512.Size,
}

// strictBase64 is the standard encoding with nonzero padding bits refused, so a digest has one
// spelling.
var strictBase64 = base64.StdEncoding.Strict()

// validIntegrity reports whether an integrity record is one a package manager writes: a single
// `<algorithm>-<base64 digest>` with a known algorithm and the digest length it produces. The
// column reports one canonical digest, so a record with options or with several hashes, which
// npm's ssri reads and can still verify a tarball with, is not reported, and one with another
// digest length is not a digest its algorithm produces. Base64 decoding skips
// carriage returns and newlines, so the payload must also equal its digest's encoding. A record
// containing a known credential format is dropped as every other value is.
func validIntegrity(integrity string) bool {
	if len(integrity) > maxIntegrityLen || !credentialFree(integrity) {
		return false
	}
	algorithm, payload, found := strings.Cut(integrity, "-")
	size, known := integrityDigestSizes[algorithm]
	if !found || !known {
		return false
	}
	decoded, err := strictBase64.DecodeString(payload)
	return err == nil && len(decoded) == size && strictBase64.EncodeToString(decoded) == payload
}

// gitShortcuts are the hosts npm's shorthand git specifiers name.
var gitShortcuts = map[string]string{
	"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org",
	"gist": "gist.github.com",
}

// resolution is what a lockfile's fetch location says: how the package is fetched and the host it
// is fetched from.
type resolution struct {
	Kind, Host string
}

// resolvedInfo reads a lockfile's fetch location as a kind and a host. Git+ forms and scp-style
// addresses are read as the ssh, https or git location they name, and a shorthand as the https
// location on its host. ok is false when anything is withheld that could be a credential: a value
// longer than this table reads, a known credential format anywhere in it, a query string, a
// password or a user name other than git. The host is still returned when it is valid, because it
// never contains the secret. A fragment is ignored without being counted, because it names a
// revision. A local location, and a `git+file:` repository, which is git, have a kind and no host,
// and are checked as locationClean checks them.
// A value in a scheme this table does not know,
// or with none, has no kind, and is ok unless it has a known credential format. No value is ok.
func resolvedInfo(raw string) (resolved resolution, ok bool) {
	if raw == "" {
		return resolution{}, true
	}
	if len(raw) > maxResolvedLen {
		return resolution{}, false
	}
	// The broad check runs only on the parts that can contain a credential, the userinfo and the
	// query, below, because a path that repeats a package name such as sk-design-system is never
	// reported.
	clean := credentialFree(raw)
	scheme, rest, hasScheme := strings.Cut(raw, ":")
	scheme = strings.ToLower(scheme)
	switch {
	case !hasScheme:
		return resolution{}, clean
	case scheme == "file" || scheme == "link" || scheme == "portal":
		return resolution{Kind: kindLocal}, clean && locationClean(raw, rest)
	case gitShortcuts[scheme] != "":
		return locate(kindGit, gitShortcuts[scheme], clean && !hasQuery(rest))
	}
	if match := scpRe.FindStringSubmatch(raw); match != nil {
		return locate(kindGit, match[1], clean && !hasQuery(raw))
	}
	kind, target := kindRemote, raw
	if after, found := strings.CutPrefix(scheme, "git+"); found {
		scheme, kind, target = after, kindGit, raw[len("git+"):]
	}
	switch scheme {
	case "git", "ssh":
		kind = kindGit
	case "http", "https":
	case "file":
		// Only `git+file:` reaches here: a repository on this disk, such as the
		// `git+file:///path#<commit>` npm writes for a local git dependency, which has no host.
		return resolution{Kind: kindGit}, clean && locationClean(target, rest)
	default:
		return resolution{}, clean
	}
	parsed, urlClean := parseLocation(target)
	if parsed == nil {
		return resolution{}, false
	}
	// The host and port are checked as the location writes them, so an empty port, as in
	// `registry.npmjs.org:`, fails the check rather than being dropped from the host reported.
	return locate(kind, parsed.Host, clean && urlClean)
}

// parseLocation parses a URL location and reports whether it is clean: no query, no password and
// no user name other than git, each also passing the broad credential check. A location that does
// not parse is nil and not clean.
func parseLocation(target string) (*url.URL, bool) {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, false
	}
	clean := parsed.RawQuery == "" && !parsed.ForceQuery && secretFree(parsed.RawQuery)
	if parsed.User != nil {
		_, hasPassword := parsed.User.Password()
		if hasPassword || parsed.User.Username() != "git" || !secretFree(parsed.User.String()) {
			clean = false
		}
	}
	return parsed, clean
}

// locationClean checks a local location, or a `git+file:` one without its `git+`: rest, the part
// after the scheme's colon, starting with `//` is a URL, such as `file:///tmp/foo` or
// `file://user@localhost/tmp/foo`, checked as parseLocation checks it, and any other part is a
// path, such as `file:../foo` or `link:./bar`, which is clean unless it has a query.
func locationClean(location, rest string) bool {
	if strings.HasPrefix(rest, "//") {
		_, clean := parseLocation(location)
		return clean
	}
	return !hasQuery(rest)
}

// secretFree reports whether the broad credential check, redact.Secret, leaves a part unchanged.
func secretFree(part string) bool { return redact.Secret(part) == part }

// hasQuery reports whether a location that is not parsed as a URL has a query before any
// fragment.
func hasQuery(location string) bool {
	location, _, _ = strings.Cut(location, "#")
	return strings.Contains(location, "?")
}

// locate builds the resolution for a host. A host that fails its check, an uppercase one or an
// IPv6 literal included, is left out and counted, and the kind is still reported.
func locate(kind, host string, clean bool) (resolution, bool) {
	if !validHost(host) {
		return resolution{Kind: kind}, false
	}
	return resolution{Kind: kind, Host: host}, clean
}

// candidate is what a format's parser read for one entry, before any check.
type candidate struct {
	name, version string
	// resolved is the fetch location as the lockfile writes it, and kind the kind to report
	// when it does not say: remote for a package a registry serves by default.
	resolved, kind string
	// integrity is the record as written. checksumOnly marks an integrity record of a form that
	// is never reported, such as Yarn Berry's cache checksum: recorded, and not listed.
	integrity      string
	checksumOnly   bool
	relationship   string
	dependencyType string
	// installScript is installScriptYes, installScriptNo or empty, as lockEntry.InstallScript.
	installScript string
	// identity tells apart two artifacts with the same name, version, kind, host and integrity,
	// such as one git repository at two commits or two local directories. It is never reported.
	// A parser sets it where the format names a revision or a location the candidate does not
	// have as resolved, and add derives it otherwise from a git or local location, or from a
	// remote location when there is no integrity record.
	identity string
	// pnpmKeys, pnpmBases and pnpmSnapshotBases are lockEntry's.
	pnpmKeys, pnpmBases, pnpmSnapshotBases []string
	// locationUnread marks a location the parser could not read and left out of resolved, such as
	// a Yarn `__archiveUrl` that does not decode. It is counted in DroppedValues as a withheld
	// location is, and the entry is still listed.
	locationUnread bool
	// lockfileVersion is the format version of the part of the file the candidate is from, when
	// it is not the file's, as for pnpm 11's setup document.
	lockfileVersion string
}

// collector gathers a file's entries: it applies every grammar, the credential check and the
// per-file cap, and merges an artifact that a lockfile records at several places into one entry.
type collector struct {
	result          parseResult
	lockfileVersion string
	byKey           map[string]int
	// resolvedCounted marks, by entry index, an entry whose resolved location was already counted
	// in DroppedValues, so a merged occurrence does not count it again.
	resolvedCounted []bool
}

func newCollector(lockfileVersion string) *collector {
	return &collector{lockfileVersion: lockfileVersion, byKey: make(map[string]int)}
}

// drop counts an entry that is not listed. Past the per-file cap nothing more is counted, as
// nothing more is listed.
func (gathered *collector) drop() {
	if !gathered.result.Truncated {
		gathered.result.Dropped++
	}
}

// add checks a candidate and lists it. An entry is one artifact: the name, version, kind, host,
// integrity record and identity. A package at several places in one lockfile with the same source
// and integrity, as npm writes a package once under each node_modules directory that has it, is
// one entry: it takes the most direct relationship, the broadest dependency type and the
// install-script mark if any place has it. The same name and version from another source, with
// another integrity, at another git revision, from another local location or, with no integrity
// record that passes its check, from another URL is another entry. An integrity record that fails
// its check keys by its URL, so two invalid ones at one URL are one entry. A dropped value is
// counted only for a listed entry, once. Past the per-file cap nothing is listed, merged or counted.
func (gathered *collector) add(found candidate) {
	if gathered.result.Truncated {
		return
	}
	if !validName(found.name) || !validVersion(found.version) {
		gathered.drop()
		return
	}
	resolved, ok := resolvedInfo(found.resolved)
	ok = ok && !found.locationUnread
	kind := resolved.Kind
	// A kind the format states, git or local, outranks the one the URL's scheme gives: pnpm
	// records a git dependency's repository as an https URL.
	if found.kind != "" && (kind == "" || found.kind != kindRemote) {
		kind = found.kind
	}
	if kind == kindLocal {
		resolved.Host = ""
	}
	integrity, integrityValid := "", found.integrity == ""
	if !integrityValid && validIntegrity(found.integrity) {
		integrity, integrityValid = found.integrity, true
	}
	recorded := found.integrity != "" || found.checksumOnly
	identity := found.identity
	// A git location names a revision, a local location a directory or file on this disk, and a
	// tarball URL with no integrity record that passes its check, whether none, one that fails it
	// or only a checksum that is never reported, is the only thing that tells two such artifacts
	// apart. A location longer than maxResolvedLen has no kind of its own, and with no integrity
	// record it keys by its digest too, so two such URLs at one version are two entries.
	withheld := len(found.resolved) > maxResolvedLen
	if identity == "" && found.resolved != "" && (kind == kindGit || kind == kindLocal ||
		((kind == kindRemote || withheld) && integrity == "")) {
		identity = locationIdentity(found.resolved)
	}
	key := strings.Join([]string{found.name, found.version, kind, resolved.Host, integrity,
		strconv.FormatBool(recorded), identity}, "\x00")
	index, seen := gathered.byKey[key]
	// Checked after validity, so the cap reports truncation only when an entry that would have
	// been listed is cut.
	if !seen && len(gathered.result.Entries) >= maxEntriesPerFile {
		gathered.result.Truncated = true
		return
	}
	lockfileVersion := gathered.lockfileVersion
	if found.lockfileVersion != "" {
		lockfileVersion = found.lockfileVersion
	}
	entry := lockEntry{Name: found.name, Version: found.version,
		LockfileVersion: lockfileVersion, Relationship: found.relationship,
		DependencyType: found.dependencyType, Kind: kind, Host: resolved.Host,
		IntegrityRecorded: recorded, Integrity: integrity, InstallScript: found.installScript,
		pnpmKeys: found.pnpmKeys, pnpmBases: found.pnpmBases,
		pnpmSnapshotBases: found.pnpmSnapshotBases}
	if !seen {
		if !ok {
			gathered.result.DroppedValues++
		}
		// An invalid integrity record keys by its URL, so a merged occurrence with another invalid
		// one at that URL is counted only here.
		if !integrityValid {
			gathered.result.DroppedValues++
		}
		// A value read from the file can be part of a longer line, which a listed entry would
		// otherwise keep in memory until the query ends, so each is copied.
		entry.Name, entry.Version = strings.Clone(entry.Name), strings.Clone(entry.Version)
		entry.LockfileVersion = strings.Clone(entry.LockfileVersion)
		entry.Host, entry.Integrity = strings.Clone(entry.Host), strings.Clone(entry.Integrity)
		gathered.byKey[key] = len(gathered.result.Entries)
		gathered.result.Entries = append(gathered.result.Entries, entry)
		gathered.resolvedCounted = append(gathered.resolvedCounted, !ok)
		return
	}
	// Two places can write different locations with the same kind and host, but a dropped one is
	// counted once for the entry.
	if !ok && !gathered.resolvedCounted[index] {
		gathered.result.DroppedValues++
		gathered.resolvedCounted[index] = true
	}
	merged := &gathered.result.Entries[index]
	// An entry that both the file and a part with its own format version list reports the file's.
	if found.lockfileVersion == "" {
		merged.LockfileVersion = strings.Clone(gathered.lockfileVersion)
	}
	merged.pnpmKeys = append(merged.pnpmKeys, entry.pnpmKeys...)
	merged.pnpmBases = append(merged.pnpmBases, entry.pnpmBases...)
	merged.pnpmSnapshotBases = append(merged.pnpmSnapshotBases, entry.pnpmSnapshotBases...)
	if relationshipRank[entry.Relationship] > relationshipRank[merged.Relationship] {
		merged.Relationship = entry.Relationship
	}
	if dependencyTypeRank[entry.DependencyType] > dependencyTypeRank[merged.DependencyType] {
		merged.DependencyType = entry.DependencyType
	}
	if installScriptRank[entry.InstallScript] > installScriptRank[merged.InstallScript] {
		merged.InstallScript = entry.InstallScript
	}
}

// locationIdentity is a digest of a fetch location as the file writes it, so two locations that
// differ only in a revision key two entries without the location being kept or reported.
func locationIdentity(location string) string {
	sum := sha256.Sum256([]byte(location))
	return string(sum[:])
}

// The order in which a merged entry's relationship and dependency type are chosen: a package any
// place of which the project root declares is direct_root, then direct_workspace and indirect, one
// any place of which ships is prod before optional, peer and dev, then config and package_manager,
// so a project's own dependency type is kept for a package pnpm's setup also has, and one any place
// of which is marked as running an install script is marked.
var (
	relationshipRank = map[string]int{"": 0, relationshipIndirect: 1, relationshipDirectWorkspace: 2,
		relationshipDirectRoot: 3}
	dependencyTypeRank = map[string]int{"": 0, dependencyTypePackageManager: 1,
		dependencyTypeConfig: 2, dependencyTypeDev: 3, dependencyTypePeer: 4,
		dependencyTypeOptional: 5, dependencyTypeProd: 6}
	installScriptRank = map[string]int{"": 0, installScriptNo: 1, installScriptYes: 2}
)

// finish returns the result with its entries sorted by name, version, kind, host and integrity,
// so the order depends on the file's content and not on map iteration.
func (gathered *collector) finish() parseResult {
	entries := gathered.result.Entries
	sort.SliceStable(entries, func(first, second int) bool {
		left, right := entries[first], entries[second]
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		if left.Version != right.Version {
			return left.Version < right.Version
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		if left.Host != right.Host {
			return left.Host < right.Host
		}
		return left.Integrity < right.Integrity
	})
	return gathered.result
}

// splitDescriptor splits `name@spec` and `@scope/name@spec`.
func splitDescriptor(descriptor string) (name, spec string, ok bool) {
	start := 0
	if strings.HasPrefix(descriptor, "@") {
		start = 1
	}
	at := strings.IndexByte(descriptor[start:], '@')
	if at < 0 || start+at == 0 {
		return "", "", false
	}
	return descriptor[:start+at], descriptor[start+at+1:], true
}

// realName resolves an npm alias: `alias@npm:real@^1.0.0` names the package real.
func realName(name, spec string) string {
	if after, found := strings.CutPrefix(spec, "npm:"); found {
		if aliased, _, ok := splitDescriptor(after); ok {
			return aliased
		}
	}
	return name
}

// unquote removes one pair of matching quotes and decodes what is between them: two single quotes
// inside single quotes are one, as YAML writes a quote there, and a double-quoted scalar with a
// backslash is decoded as a JSON string, as Yarn writes one. A double-quoted scalar that does not
// decode as JSON, such as one with a YAML-only escape, keeps its text between the quotes.
func unquote(text string) string {
	text = strings.TrimSpace(text)
	if len(text) < 2 || (text[0] != '"' && text[0] != '\'') || text[len(text)-1] != text[0] {
		return text
	}
	inner := text[1 : len(text)-1]
	switch {
	case text[0] == '\'':
		return strings.ReplaceAll(inner, "''", "'")
	case strings.IndexByte(inner, '\\') >= 0:
		var decoded string
		if json.Unmarshal([]byte(text), &decoded) == nil {
			return decoded
		}
	}
	return inner
}

// jsonTooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings. It runs before the document is decoded, so a crafted file
// nested thousands deep is refused in one linear pass rather than handed to the decoder.
func jsonTooDeep(data []byte) bool {
	depth, inString, escaped := 0, false, false
	for _, char := range data {
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
			if depth > maxJSONDepth {
				return true
			}
		case char == '}' || char == ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// malformedJSON returns a malformed result for a document nested deeper than maxJSONDepth or that
// is not valid JSON, with the line of the first syntax error, and reports whether it did. Both
// checks are linear passes that keep nothing, so a file is refused before any of it is decoded.
func malformedJSON(data []byte) (parseResult, bool) {
	if jsonTooDeep(data) {
		return parseResult{Malformed: true}, true
	}
	if json.Valid(data) {
		return parseResult{}, false
	}
	result := parseResult{Malformed: true}
	var syntaxErr *json.SyntaxError
	if errors.As(json.Unmarshal(data, new(any)), &syntaxErr) {
		// Offset is the number of bytes read when the error was found, so the offending byte, or
		// the last byte of a file cut short, is the one before it.
		result.ErrorLine = lineAt(data, syntaxErr.Offset-1)
	}
	return result, true
}

// jsonMembers calls visit with the key and the raw value of each member of the JSON object data,
// in order, until visit returns false, and reports false when data is not an object. data must be
// valid JSON, which json.Valid checks once for the whole file, so the scan only finds where each
// value ends. A value is a slice of data rather than a copy, so a member costs memory only when
// visit decodes it.
func jsonMembers(data []byte, visit func(key string, value []byte) bool) bool {
	index := jsonSpace(data, 0)
	if index >= len(data) || data[index] != '{' {
		return false
	}
	for index = jsonSpace(data, index+1); index < len(data) && data[index] != '}'; {
		keyEnd := jsonSkip(data, index)
		key, ok := jsonKey(data[index:keyEnd])
		if !ok {
			return false
		}
		start := jsonSpace(data, jsonSpace(data, keyEnd)+1)
		end := jsonSkip(data, start)
		if !visit(key, data[start:end]) {
			return true
		}
		index = jsonSpace(data, end)
		if index < len(data) && data[index] == ',' {
			index = jsonSpace(data, index+1)
		}
	}
	return true
}

// jsonKey decodes a member's key. A key with no escape and valid UTF-8 is its own text, which
// costs one copy and no decoder, so a file of many short members allocates in proportion to its
// keys.
func jsonKey(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' &&
		bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
		return string(raw[1 : len(raw)-1]), true
	}
	// The decoder runs before key is read: the order of a call and a variable in one return
	// statement is not specified.
	var key string
	err := json.Unmarshal(raw, &key)
	return key, err == nil
}

// jsonElements calls visit with each element of the JSON array data, as jsonMembers does for an
// object's members, and reports false when data is not an array.
func jsonElements(data []byte, visit func(element []byte) bool) bool {
	index := jsonSpace(data, 0)
	if index >= len(data) || data[index] != '[' {
		return false
	}
	for index = jsonSpace(data, index+1); index < len(data) && data[index] != ']'; {
		end := jsonSkip(data, index)
		if !visit(data[index:end]) {
			return true
		}
		index = jsonSpace(data, end)
		if index < len(data) && data[index] == ',' {
			index = jsonSpace(data, index+1)
		}
	}
	return true
}

// jsonMember returns the raw value of the last member named key in the JSON object data, as the
// decoder keeps the last of a repeated key, or nil when there is none.
func jsonMember(data []byte, key string) []byte {
	var found []byte
	jsonMembers(data, func(name string, value []byte) bool {
		if name == key {
			found = value
		}
		return true
	})
	return found
}

// jsonNull reports whether a raw JSON value is absent or null, which the decoder leaves as the
// zero value.
func jsonNull(value []byte) bool {
	return value == nil || bytes.Equal(value, []byte("null"))
}

// jsonSpace returns the index of the first byte at or after index that is not JSON whitespace.
func jsonSpace(data []byte, index int) int {
	for index < len(data) && (data[index] == ' ' || data[index] == '\t' || data[index] == '\n' ||
		data[index] == '\r') {
		index++
	}
	return index
}

// jsonSkip returns the index just past the valid JSON value that starts at index: a string to
// its closing quote, an object or array to its matching bracket, counting brackets outside strings
// as jsonTooDeep does, and a number or literal to the next delimiter.
func jsonSkip(data []byte, index int) int {
	depth, inString, escaped := 0, false, false
	for position := index; position < len(data); position++ {
		char := data[position]
		switch {
		case escaped:
			escaped = false
		case inString:
			switch char {
			case '\\':
				escaped = true
			case '"':
				inString = false
				if depth == 0 {
					return position + 1
				}
			}
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			// At depth 0 the bracket closes the container a number or literal is in.
			if depth == 0 {
				return position
			}
			depth--
			if depth == 0 {
				return position + 1
			}
		case depth == 0 && (char == ',' || char == ' ' || char == '\t' || char == '\n' ||
			char == '\r'):
			return position
		}
	}
	return len(data)
}

// forEachLine calls visit with each line of data, without its line ending, and its 1-based
// number, until visit returns false.
func forEachLine(data []byte, visit func(number int, line string) bool) {
	number := 0
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		var line []byte
		if end < 0 {
			line, data = data, nil
		} else {
			line, data = data[:end], data[end+1:]
		}
		number++
		if !visit(number, strings.TrimSuffix(string(line), "\r")) {
			return
		}
	}
}

// lineAt returns the 1-based line of the byte at an offset.
func lineAt(data []byte, offset int64) int {
	offset = max(0, min(offset, int64(len(data))))
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}
