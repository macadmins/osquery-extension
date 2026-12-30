package js_packages

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // only the digest length of a recorded sha1 integrity is checked
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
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
	// Patched is patchedYes when the package manager applied a patch to the package after fetching
	// it, one the install stops for when it fails, as npm's and pnpm's patchedDependencies, Yarn
	// Berry's `patch:` protocol and Bun's patchedDependencies do, patchedNo when the file records
	// no patch for it, and empty when the file cannot say, which the INTEGER column reports as
	// NULL.
	Patched string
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
	// CommentLines counts the lines of a pnpm or Yarn lockfile or install record with a comment
	// after their content, which cutTrailingComment cuts off before the line is read.
	CommentLines int
	// Truncated is true when the file has more artifacts than maxEntriesPerFile or more records
	// or declared names than maxRecordsPerFile, and RecordCapReached is true for the second.
	Truncated        bool
	RecordCapReached bool
	// WorkspaceLimit is the bound on npm workspace patterns that kept a pattern out or a match
	// from being made, maxWorkspaceGlobs or maxWorkspaceMatchWork, or 0. A path not matched is
	// not a workspace member, so a member can be listed as a package, and an exclusion kept out
	// excludes nothing, so a local package it names can be left out as a member.
	WorkspaceLimit int64
	// KeyLimit is maxYarnClassicKeys when a Yarn Classic file has more descriptors than are kept as
	// keys, so an entry a later one replaces can be listed, or 0.
	KeyLimit int64
	// ErrorLine is the line of the first syntax error, or 0 when it is not known. It is set
	// only with Malformed.
	ErrorLine int
	// EnginesUnchecked is set for a package.json whose devEngines.packageManager version is a range
	// this table does not evaluate, where Corepack throws when the range is not met, so its pin is
	// listed or left out as it would be were the range met, and the file is flagged.
	EnginesUnchecked bool
	// Malformed is true when the file is not a lockfile this parser reads. Nothing is listed
	// from it, because a recovered fragment of a broken file can pair one package's name with
	// another's version. Unsupported is true when the file declares a format version this
	// parser does not read, and nothing is listed from it either.
	Malformed   bool
	Unsupported bool
	// Undecided is true, at ErrorLine, for a Berry yarn.lock with a tab that Yarn's readers do not
	// read the same way, and for a Berry yarn.lock or a .yarn-state.yml with a YAML explicit key
	// in a form its reader does not read, as yamlExplicitKey says, so nothing is listed from it.
	// pnpm's files read such a key, and a pnpm 11 document marker that is not exactly `---`, as
	// FormUnmodeled, as they hold no tab ambiguity.
	Undecided bool
	// FormUnmodeled is true, at ErrorLine, for a Yarn Classic yarn.lock with a line neither Yarn
	// 1.22.22's writer nor npm's emits there, as parseYarnClassic says, a .yarn-state.yml with a
	// repeated `locations` key or an item at another indentation, as parseYarnState says, or a pnpm
	// file with a resolution key yamlPlainKeyTyped refuses or a flow collection where a key is due,
	// so nothing is listed from it.
	FormUnmodeled bool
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
	// decoded. npm version 2 to 4 and Bun nest about six deep. npm version 1 nests two levels per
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

	patchedYes = "1"
	patchedNo  = "0"
)

// preReleaseIdentifier is one identifier of a version's pre-release: a number with no leading
// zero, or a run of digits, letters and hyphens with at least one letter or hyphen.
const preReleaseIdentifier = `(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`

// npmNamePattern is an npm package name, an optional scope and a name, as nameRe matches it whole
// and bunKeyRe matches a path of them.
const npmNamePattern = `(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*`

// The grammars of the reported values. They are narrower than what the package managers
// accept, so free text cannot reach a column: a value they would accept and these refuse is
// dropped and counted, never reported altered.
var (
	// An npm package name: an optional scope and a name, in the characters npm allows in a
	// registry name today and legacy upper-case letters.
	nameRe = regexp.MustCompile(`^` + npmNamePattern + `$`)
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

// nodeSemverNumbers reports whether a valid version's three numbers are at most JavaScript's
// Number.MAX_SAFE_INTEGER, past which node-semver, which npm, pnpm, Yarn and Corepack use,
// refuses the version (classes/semver.js at v7.8.6). Bun reads them as unsigned 64-bit numbers
// (VersionType<u64> in src/semver/Version.rs at bun-v1.4.5).
func nodeSemverNumbers(version string) bool {
	match := versionRe.FindStringSubmatch(version)
	for _, part := range match[1:4] {
		if number, err := strconv.ParseUint(part, 10, 64); err != nil || number > maxSafeInteger {
			return false
		}
	}
	return true
}

// validHost reports whether a fetch host can be reported as the package manager uses it: hostRe's
// characters, each dot-separated label 1 to 63 characters with a letter or digit at both ends, as
// a DNS name has, no label that starts with `xn--`, which each package manager's URL parser checks
// with its own IDNA implementation and can refuse, an address in the dotted-decimal form URL
// parsers write when the last label is a number, as the WHATWG URL parser reads `127.1` and
// `0x7f.0.0.1` as 127.0.0.1, and a port, when there is one, from 1 to 65535. The WHATWG rule is
// for an http or https location, urlRules. git and ssh resolve a host with getaddrinfo, and git
// over https with libcurl, which read it as an IPv4 address only when every label is a number
// (inet_aton), so for them a name such as `build.0xabc` is a DNS name and `127.1` is still an
// address not as written.
func validHost(host string, urlRules bool) bool {
	if len(host) > maxHostLen+6 || !hostRe.MatchString(host) || !credentialFree(host) {
		return false
	}
	name, port, hasPort := strings.Cut(host, ":")
	if number, err := strconv.Atoi(port); hasPort && (err != nil || number < 1 || number > 65535) {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	// A label of digits, or `0x` and hexadecimal digits, is a number.
	number := func(label string) bool {
		hexadecimal := strings.HasPrefix(label, "0x") &&
			strings.Trim(label[2:], "0123456789abcdef") == ""
		return hexadecimal || strings.Trim(label, "0123456789") == ""
	}
	// Any label that is not a number makes the host a name, for getaddrinfo.
	named := slices.ContainsFunc(labels, func(label string) bool { return !number(label) })
	if (urlRules && !number(labels[len(labels)-1])) || (!urlRules && named) {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Is4() && address.String() == name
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
// A `git+`, `git:` or `ssh:` location that does not parse as a URL keeps the git kind and has no
// host, and an http or https one has neither. A value in a scheme this table does not know,
// or with none, has no kind, and is ok unless it has a known credential format. No value is ok.
// git marks a location the format says git fetches, such as pnpm's https repository, whose host
// takes git's rules rather than the URL ones.
func resolvedInfo(raw string, git bool) (resolved resolution, ok bool) {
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
		return locate(kindGit, gitShortcuts[scheme], clean && !hasQuery(rest), false)
	}
	if match := scpRe.FindStringSubmatch(raw); match != nil {
		return locate(kindGit, match[1], clean && !hasQuery(raw), false)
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
		// A git location that is not a URL, such as the scp-style
		// `git+ssh://git@git.example.com:group/pkg.git#<commit>` npm, Yarn Classic and Berry write
		// for a host hosted-git-info does not know, is git by its scheme, so it keeps that kind and
		// its commit still keys the entry. Its host is withheld.
		if kind == kindGit {
			return resolution{Kind: kindGit}, false
		}
		return resolution{}, false
	}
	// The host and port are checked as the location writes them, so an empty port, as in
	// `registry.npmjs.org:`, fails the check rather than being dropped from the host reported.
	// git fetches a `git+https:` location with libcurl, which reads a host as an address only
	// when every label is a number, as getaddrinfo does, so only a plain http or https location
	// takes the WHATWG rule.
	urlRules := kind != kindGit && !git && (scheme == "http" || scheme == "https")
	return locate(kind, parsed.Host, clean && urlClean, urlRules)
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
func locate(kind, host string, clean, urlRules bool) (resolution, bool) {
	if !validHost(host, urlRules) {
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
	integrity    string
	checksumOnly bool
	// checksumUnread marks a record of such a form that fails its check, such as a Corepack hash
	// in a form this table does not check. It is counted in DroppedValues once per listed entry.
	checksumUnread bool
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
	// patch tells apart a copy of an artifact that the package manager changed after the fetch, as
	// npm's patchedDependencies does, from another copy with another patch or none. It is part of
	// the key alongside identity, so it does not replace the location an artifact with no
	// integrity record keys by, and it is never reported. A candidate with one is patched.
	patch string
	// patchUnknown marks a candidate whose file cannot say whether it is patched, so patched is
	// NULL, such as a pnpm package with no snapshot of its own that names a hash, or a Yarn patch
	// locator whose every patch is optional, which Yarn skips when it fails to apply. A patch it
	// has still keys it.
	patchUnknown bool
	// pnpmKeys, pnpmBases and pnpmSnapshotBases are lockEntry's.
	pnpmKeys, pnpmBases, pnpmSnapshotBases []string
	// locationUnread marks a location the parser could not read and left out of resolved, such as
	// a Yarn `__archiveUrl` that does not decode. It is counted in DroppedValues as a withheld
	// location is, and the entry is still listed.
	locationUnread bool
	// integrityUnread marks an integrity record the parser could not read as text, such as an npm
	// `integrity` that npm copied from a package.json as a value that is not a string, with
	// integrity left empty. It is recorded and counted, and keys, as a record that fails its check.
	integrityUnread bool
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
	// wideNumbers keeps a version whose numbers fit 64 bits, as Bun reads them, rather than only
	// those node-semver reads.
	wideNumbers bool
}

// newCollector starts a collector for one file. A version number past JavaScript's largest safe
// integer is dropped and counted unless wideNumbers is set, for Bun.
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
// integrity record, identity and patch. A package at several places in one lockfile with the same
// source and integrity, as npm writes a package once under each node_modules directory that has
// it, is one entry: it takes the most direct relationship, the broadest dependency type and the
// install-script mark if any place has it. The same name and version from another source, with
// another integrity, at another git revision, from another local location or, with no integrity
// record that passes its check, from another URL, or with another patch or none, is another
// entry. An integrity record that fails its check keys by its URL, so two invalid ones at one URL
// are one entry. A dropped value is counted only for a listed entry, once. Past the per-file cap
// nothing is listed, merged or counted.
func (gathered *collector) add(found candidate) {
	if gathered.result.Truncated {
		return
	}
	if !validName(found.name) || !validVersion(found.version) ||
		(!gathered.wideNumbers && !nodeSemverNumbers(found.version)) {
		gathered.drop()
		return
	}
	resolved, ok := resolvedInfo(found.resolved, found.kind == kindGit)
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
	integrity, integrityValid := "", found.integrity == "" && !found.integrityUnread
	if !integrityValid && validIntegrity(found.integrity) {
		integrity, integrityValid = found.integrity, true
	}
	recorded := found.integrity != "" || found.checksumOnly || found.integrityUnread
	patched := patchedNo
	switch {
	case found.patchUnknown:
		patched = ""
	case found.patch != "":
		patched = patchedYes
	}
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
		strconv.FormatBool(recorded), identity, found.patch, patched}, "\x00")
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
		Patched: patched, pnpmKeys: found.pnpmKeys, pnpmBases: found.pnpmBases,
		pnpmSnapshotBases: found.pnpmSnapshotBases}
	if !seen {
		if !ok {
			gathered.result.DroppedValues++
		}
		// An invalid integrity record keys by its URL, so a merged occurrence with another invalid
		// one at that URL is counted only here.
		if !integrityValid || found.checksumUnread {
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

// realName resolves an npm alias in Yarn Berry: `alias@npm:real@^1.0.0` names the package real. Berry
// reads `npm:real`, with no range, as a dist-tag of the package alias (NpmTagResolver in
// plugin-npm), so it is no alias. classicRealName reads Yarn Classic's.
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
	text = strings.Trim(text, " \t")
	if len(text) < 2 || (text[0] != '"' && text[0] != '\'') || text[len(text)-1] != text[0] {
		return text
	}
	inner := text[1 : len(text)-1]
	switch {
	case text[0] == '\'':
		return strings.ReplaceAll(inner, "''", "'")
	case strings.IndexByte(inner, '\\') >= 0:
		if decoded, valid := yamlDecodeEscapes(inner); valid {
			return decoded
		}
	}
	return inner
}

// yamlEscapeRunes are the one-character escapes of a double-quoted YAML scalar and what js-yaml
// decodes each to (simpleEscapeSequence in loader.js at 3.14.1 and 4.1.0).
var yamlEscapeRunes = map[byte]rune{'0': 0, 'a': 7, 'b': 8, 't': 9, '\t': 9, 'n': 10, 'v': 11,
	'f': 12, 'r': 13, 'e': 27, ' ': ' ', '"': '"', '/': '/', '\\': '\\', 'N': 0x85, '_': 0xA0,
	'L': 0x2028, 'P': 0x2029}

// yamlDecodeEscapes decodes the escapes of a double-quoted YAML scalar's text as js-yaml does,
// and reports false for an escape yamlEscapeLength refuses. js-yaml sums an escape's hexadecimal
// digits with a 32-bit shift, so a `\U` escape of 0x80000000 or more is negative, and
// charFromCodepoint writes a value up to 0xFFFF, a negative one included, as the one UTF-16 code
// unit String.fromCharCode keeps of it, its low 16 bits, and a larger one as the two code units
// its formula gives, which wrap for a value past U+10FFFF (readDoubleQuotedScalar and
// charFromCodepoint in loader.js at 3.14.1 and 4.1.0). JavaScript joins a high surrogate and the
// low one right after it, from any escapes, into one character, and the scalar keeps a surrogate
// left alone. Such a surrogate is written here as its three-byte WTF-8 form, which no other
// character's UTF-8 shares, so two keys compare equal only when js-yaml's strings do.
func yamlDecodeEscapes(inner string) (string, bool) {
	var decoded strings.Builder
	high := rune(-1)
	flush := func() {
		if high >= 0 {
			yamlWriteSurrogate(&decoded, high)
			high = -1
		}
	}
	unit := func(code rune) {
		switch {
		case high >= 0 && code >= 0xDC00 && code <= 0xDFFF:
			decoded.WriteRune(utf16.DecodeRune(high, code))
			high = -1
			return
		case code >= 0xD800 && code <= 0xDBFF:
			flush()
			high = code
			return
		}
		flush()
		if code >= 0xDC00 && code <= 0xDFFF {
			yamlWriteSurrogate(&decoded, code)
			return
		}
		decoded.WriteRune(code)
	}
	for index := 0; index < len(inner); index++ {
		if inner[index] != '\\' {
			flush()
			decoded.WriteByte(inner[index])
			continue
		}
		length, valid := yamlEscapeLength(inner[index+1:])
		if !valid {
			return "", false
		}
		escape := inner[index+1 : index+1+length]
		index += length
		if single, found := yamlEscapeRunes[escape[0]]; found && length == 1 {
			unit(single)
			continue
		}
		digits, _ := strconv.ParseUint(escape[1:], 16, 32)
		code := int64(int32(uint32(digits)))
		if code <= 0xFFFF {
			unit(rune(uint16(code)))
			continue
		}
		unit(rune(uint16(((code - 0x10000) >> 10) + 0xD800)))
		unit(rune(uint16(((code - 0x10000) & 0x3FF) + 0xDC00)))
	}
	flush()
	return decoded.String(), true
}

// yamlWriteSurrogate writes a lone UTF-16 surrogate code unit as the three bytes UTF-8's
// pattern gives it (WTF-8), which Go's UTF-8 encoder would replace with U+FFFD.
func yamlWriteSurrogate(decoded *strings.Builder, code rune) {
	decoded.WriteByte(byte(0xE0 | code>>12))
	decoded.WriteByte(byte(0x80 | code>>6&0x3F))
	decoded.WriteByte(byte(0x80 | code&0x3F))
}

// jsonTooDeep reports whether a JSON document nests objects and arrays deeper than maxJSONDepth,
// skipping brackets inside strings. It runs before the document is decoded, so a crafted file
// nested thousands deep is refused in one linear pass rather than handed to the decoder.
func jsonTooDeep(data []byte) bool { return jsonDeeperThan(data, maxJSONDepth) }

// decoderMaxDepth is the deepest nesting encoding/json's scanner reads, so json.Valid reports false
// for a document nested deeper, whether or not it is otherwise valid.
const decoderMaxDepth = 10000

// jsonDeeperThan reports whether a JSON document nests objects and arrays deeper than limit,
// skipping brackets inside strings.
func jsonDeeperThan(data []byte, limit int) bool {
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
			if depth > limit {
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
	return invalidJSON(data)
}

// refusedJSON is malformedJSON for a file its tool reads with JavaScript's JSON.parse or as a
// JavaScript object literal, both of which read a document nested deeper than maxJSONDepth (V8's
// JSON parser keeps its own stack rather than recursing). A document nested deeper than
// maxJSONDepth that is valid JSON, which the tool reads and this table does not read that deep, is
// not modeled rather than malformed, and so is one nested deeper than decoderMaxDepth whose strings
// and brackets all close, whose validity json.Valid does not decide. Any other deep document is
// malformed at the line of its first syntax error.
func refusedJSON(data []byte) (parseResult, bool) {
	if !jsonTooDeep(data) {
		return invalidJSON(data)
	}
	if json.Valid(data) || jsonDeeperThan(data, decoderMaxDepth) && jsonClosed(data) {
		return parseResult{FormUnmodeled: true}, true
	}
	return invalidJSON(data)
}

// jsonClosed reports whether every string, object and array a document opens is closed and no
// bracket closes one that is not open, skipping brackets inside strings. It does not match the
// kind of bracket.
func jsonClosed(data []byte) bool {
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
		case char == '}' || char == ']':
			if depth == 0 {
				return false
			}
			depth--
		}
	}
	return depth == 0 && !inString
}

// invalidJSON returns a malformed result for a document that is not valid JSON, with the line of
// the first syntax error, and reports whether it did.
func invalidJSON(data []byte) (parseResult, bool) {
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

// jsoncForms reports how data, a bun.lock or the object literal a .pnp.cjs embeds, differs from
// what devclients.StripJSONC reads, in forms neither Bun's writer nor Yarn's writes there.
// breakDiffers is a `//` comment that a line break other than a line feed ends: a carriage return
// before anything but a line feed, U+2028 or U+2029. Bun's JSON lexer (json_index.rs and
// json_stage2.rs at bun-v1.4.5) and JavaScript end the comment there and read the rest of its line,
// and StripJSONC removes the comment to the next line feed, as the editors whose files it also reads
// do. emptyElement is a comma with no value before it in its object or array, after `{`, `[` or
// another comma, which Bun's parser refuses (parse_array and parse_object in json_stage2.rs) and
// JavaScript refuses in an object or reads as a hole in an array, while StripJSONC removes one before
// a closing bracket. Strings and block comments are skipped as StripJSONC skips them, and a block
// comment that does not close ends the scan, which StripJSONC then refuses.
func jsoncForms(data []byte) (breakDiffers, emptyElement bool) {
	inString, escaped := false, false
	// previous is the last byte outside strings, comments and white space.
	var previous byte
	for index := 0; index < len(data); index++ {
		char := data[index]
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
			inString, previous = true, char
		case char == '/' && index+1 < len(data) && data[index+1] == '/':
			for index += 2; index < len(data) && data[index] != '\n'; index++ {
				if lineBreakNotFeed(data, index) {
					breakDiffers = true
				}
			}
		case char == '/' && index+1 < len(data) && data[index+1] == '*':
			end := bytes.Index(data[index+2:], []byte("*/"))
			if end < 0 {
				return breakDiffers, emptyElement
			}
			index += end + 3
		case char == ' ' || char == '\t' || char == '\n' || char == '\r':
		default:
			emptyElement = emptyElement || char == ',' && (previous == '{' || previous == '[' || previous == ',')
			previous = char
		}
	}
	return breakDiffers, emptyElement
}

// lineBreakNotFeed reports whether data has, at index, a line break JavaScript reads that a line
// feed does not follow: a carriage return before anything but a line feed or the end, U+2028 or
// U+2029.
func lineBreakNotFeed(data []byte, index int) bool {
	if data[index] == '\r' {
		return index+1 < len(data) && data[index+1] != '\n'
	}
	return data[index] == 0xE2 && index+2 < len(data) && data[index+1] == 0x80 &&
		(data[index+2] == 0xA8 || data[index+2] == 0xA9)
}

// jsonMembers calls visit with the key and the raw value of each member of the JSON object data,
// in order, until visit returns false, and reports false when data is not an object or has a key
// jsonKey refuses. Such a member is skipped and the others are visited, so a caller that lists
// the members withholds the object, and jsonMember still finds the last member of a name. data
// must be valid JSON, which json.Valid checks once for the whole file, so the scan only finds
// where each value ends. A value is a slice of data rather than a copy, so a member costs memory
// only when visit decodes it.
func jsonMembers(data []byte, visit func(key string, value []byte) bool) bool {
	return jsonMembersEscaped(data, func(key string, _ bool, value []byte) bool { return visit(key, value) })
}

// jsonMembersEscaped is jsonMembers, and also reports whether each key as written has an escape.
func jsonMembersEscaped(data []byte, visit func(key string, escaped bool, value []byte) bool) bool {
	read := true
	isObject := jsonEachMember(data, func(raw []byte, key string, keyRead bool, value []byte) bool {
		if !keyRead {
			read = false
			return true
		}
		return visit(key, bytes.IndexByte(raw, '\\') >= 0, value)
	})
	return isObject && read
}

// jsonEachMember calls visit with each member of the JSON object data, in order, until visit
// returns false: its key as written, with its quotes, the key as jsonKey decodes it and whether
// jsonKey reads it, and its raw value. It reports false when data is not an object. A caller
// that counts what it does not read visits a refused key here, which jsonMembers skips.
func jsonEachMember(data []byte, visit func(raw []byte, key string, keyRead bool, value []byte) bool) bool {
	return jsonRawMembers(data, func(raw, value []byte) bool {
		key, keyRead := jsonKey(raw)
		return visit(raw, key, keyRead, value)
	})
}

// jsonRawMembers calls visit with each member of the JSON object data, in order, until visit
// returns false: its key as written, with its quotes, and its raw value, both slices of data. It
// reports false when data is not an object. A scan of many members here allocates nothing.
func jsonRawMembers(data []byte, visit func(raw, value []byte) bool) bool {
	index := jsonSpace(data, 0)
	if index >= len(data) || data[index] != '{' {
		return false
	}
	for index = jsonSpace(data, index+1); index < len(data) && data[index] != '}'; {
		keyEnd := jsonSkip(data, index)
		start := jsonSpace(data, jsonSpace(data, keyEnd)+1)
		end := jsonSkip(data, start)
		if !visit(data[index:keyEnd], data[start:end]) {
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
// keys. A key with an unpaired UTF-16 surrogate escape is refused: Go's encoding/json writes
// U+FFFD for it (`unquoteBytes`), so `"\ud800"` and `"\ufffd"` would be one name, while
// JSON.parse, which npm, Corepack and Yarn's Plug'n'Play loader read JSON with, reads a `\u`
// escape as one UTF-16 code unit and keeps the two apart.
func jsonKey(raw []byte) (string, bool) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' &&
		bytes.IndexByte(raw, '\\') < 0 && utf8.Valid(raw) {
		return string(raw[1 : len(raw)-1]), true
	}
	if !surrogatesPaired(raw) {
		return "", false
	}
	// The decoder runs before key is read: the order of a call and a variable in one return
	// statement is not specified.
	var key string
	err := json.Unmarshal(raw, &key)
	return key, err == nil
}

// jsonString decodes a raw JSON value that is a string, and reports false for any other value
// and for a string with an unpaired UTF-16 surrogate escape, which jsonKey refuses too.
func jsonString(raw []byte, target *string) bool {
	return len(raw) > 0 && raw[0] == '"' && surrogatesPaired(raw) && json.Unmarshal(raw, target) == nil
}

// surrogatesPaired reports whether every `\u` escape of a high surrogate in raw, valid JSON text,
// is followed by a `\u` escape of a low surrogate, and no low surrogate escape stands alone, which
// are the pairs Go's encoding/json decodes as one rune. Every other escape is skipped whole.
func surrogatesPaired(raw []byte) bool {
	for index := 0; index < len(raw); index++ {
		if raw[index] != '\\' {
			continue
		}
		unit := escapedUnit(raw, index)
		switch {
		case unit >= 0xD800 && unit <= 0xDBFF:
			if low := escapedUnit(raw, index+6); low < 0xDC00 || low > 0xDFFF {
				return false
			}
			index += 11
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return false
		default:
			index++
		}
	}
	return true
}

// escapedUnit returns the code unit of the `\u` escape at index in raw, or -1 when there is none.
func escapedUnit(raw []byte, index int) int {
	if index < 0 || index+6 > len(raw) || raw[index] != '\\' || raw[index+1] != 'u' {
		return -1
	}
	unit := 0
	for _, char := range raw[index+2 : index+6] {
		var digit byte
		switch {
		case char >= '0' && char <= '9':
			digit = char - '0'
		case char >= 'a' && char <= 'f':
			digit = char - 'a' + 10
		case char >= 'A' && char <= 'F':
			digit = char - 'A' + 10
		default:
			return -1
		}
		unit = unit<<4 | int(digit)
	}
	return unit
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
// decoder keeps the last of a repeated key, or nil when there is none. A member whose key jsonKey
// refuses is skipped, as JSON.parse reads its name as a string with a lone surrogate, which no key
// in UTF-8 equals.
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

// jsonNumber reports whether a raw JSON value is a number.
func jsonNumber(value []byte) bool {
	return len(value) > 0 && (value[0] == '-' || value[0] >= '0' && value[0] <= '9')
}

// jsonPlainInteger reports whether a raw JSON number is written as an integer: an optional minus
// sign and digits, with no fraction or exponent.
func jsonPlainInteger(value []byte) bool {
	digits := bytes.TrimPrefix(value, []byte("-"))
	if len(digits) == 0 {
		return false
	}
	for _, char := range digits {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// jsonFalsy reports whether a raw JSON value is one JavaScript reads as false: absent, null,
// false, an empty string as written, or a number that is zero.
func jsonFalsy(value []byte) bool {
	var number float64
	return jsonNull(value) || string(value) == "false" || string(value) == `""` ||
		(value[0] == '-' || value[0] >= '0' && value[0] <= '9') && json.Unmarshal(value, &number) == nil &&
			number == 0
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
// number, until visit returns false. A line ends at a LF, a CR LF or a CR alone, as js-yaml 3.14.1
// and 4.1.0 end one (is_EOL and readLineBreak in loader.js).
func forEachLine(data []byte, visit func(number int, line string) bool) {
	number := 0
	for len(data) > 0 {
		var line []byte
		line, data = nextLine(data)
		number++
		if !visit(number, string(line)) {
			return
		}
	}
}

// yamlExplicitKey reports whether a YAML line's content, after its indentation and any sequence
// dashes, starts with an explicit key's `?`, a `?` before a space, a tab or the line's end, which
// js-yaml 3 and 4 read as an explicit key (readBlockMapping in loader.js at 3.14.1 and 4.1.0).
// js-yaml's dump, and Yarn's stringifySyml, write one only for a key longer than 1,024
// characters, as `? key` with the value after a `:` on the next line. A reader that reads explicit
// keys reads only that form, as yamlExplicitKeyRead and yamlExplicitValueRead say, where it
// expects a key, and a file with any other is undecided rather than malformed, as js-yaml may
// read it.
func yamlExplicitKey(line string) bool {
	content := strings.TrimLeft(line, " \t")
	for len(content) > 0 && content[0] == '-' &&
		(len(content) == 1 || content[1] == ' ' || content[1] == '\t') {
		content = strings.TrimLeft(content[1:], " \t")
	}
	return content == "?" || strings.HasPrefix(content, "? ") || strings.HasPrefix(content, "?\t")
}

// yamlExplicitKeyRead reports whether a line is an explicit key in the one form the readers read:
// `? ` at the given indentation, with no tab anywhere in the line, followed by the start of a plain
// or quoted scalar, not a space, a block scalar, a flow collection, an anchor, an alias, a tag, a
// comment, a reserved indicator or another indicator, and with no block mapping separator after
// the key, as `? x: 1` or `? key:`, which js-yaml reads as a compact mapping that is the key
// (allowCompact in readBlockMapping at 3.14.1 and 4.1.0), keyed by its String,
// "[object Object]", not by the text.
func yamlExplicitKeyRead(line string, indent int) bool {
	if len(line) < indent || strings.TrimLeft(line[:indent], " ") != "" ||
		strings.IndexByte(line, '\t') >= 0 {
		return false
	}
	key, found := strings.CutPrefix(line[indent:], "? ")
	if _, _, separated := splitKeyRaw(key); separated {
		return false
	}
	return found && key != "" && strings.IndexByte(" |>[]{},&*!#%@`", key[0]) < 0 &&
		(strings.IndexByte("-?:", key[0]) < 0 || (len(key) > 1 && key[1] != ' '))
}

// yamlExplicitValueRead reports whether a line is the `:` after an explicit key in the form the
// readers read: `:` at the given indentation, with no tab anywhere in the line, followed by the
// line's end, by spaces alone, or by one space and the value's first field. writeBlockMapping in
// js-yaml's dumper.js at 4.1.0 writes `:` alone or `: ` and the field. With more spaces before the
// field, js-yaml reads the compact mapping's fields at the field's column, deeper than the readers
// read them, so that line is not this form. Nor is a value that starts with an indicator and a
// space or the line's end, as yamlExplicitKeyRead checks a key: `: ? key`, which js-yaml reads as
// a compact mapping whose first key is explicit, `: - a: 1`, a compact sequence, or `: : value`,
// which it refuses, forms neither writer emits. Nor is a value that starts with a character no
// plain scalar starts with (readPlainScalar), as yamlExplicitKeyRead refuses it in a key: a flow
// collection, which `key: value` would misread, a block scalar, an anchor, an alias, a tag, a
// reserved indicator or a stray flow indicator, all but the `{}` js-yaml writes for an empty
// mapping, which the reader takes as an entry with no fields, and a `#` that starts a comment.
func yamlExplicitValueRead(line string, indent int) bool {
	if len(line) < indent || strings.TrimLeft(line[:indent], " ") != "" ||
		strings.IndexByte(line, '\t') >= 0 {
		return false
	}
	rest, found := strings.CutPrefix(line[indent:], ":")
	if !found || strings.TrimLeft(rest, " ") == "" {
		return found
	}
	field, spaced := strings.CutPrefix(rest, " ")
	if spaced && strings.TrimRight(field, " ") == "{}" {
		return true
	}
	return spaced && field != "" && strings.IndexByte(" |>[]{},&*!%@`", field[0]) < 0 &&
		(strings.IndexByte("-?:", field[0]) < 0 || (len(field) > 1 && field[1] != ' '))
}

// nextLine splits data at its first line ending, a LF, a CR LF or a CR alone.
func nextLine(data []byte) (line, rest []byte) {
	end := bytes.IndexAny(data, "\r\n")
	switch {
	case end < 0:
		return data, nil
	case data[end] == '\r' && end+1 < len(data) && data[end+1] == '\n':
		return data[:end], data[end+2:]
	}
	return data[:end], data[end+1:]
}

// yamlUnprintableLine returns the line of the first character js-yaml may refuse in a file it
// reads, counted as forEachLine counts lines, or 0. js-yaml 3.14.1 and 4.1.0 refuse a NUL anywhere
// in the input, a comment included, before reading any of it ("null byte is not allowed in input"
// in loadDocuments), refuse a plain or block scalar, a key included, holding a C0 control other
// than a tab, LF or CR, DEL, a C1 control other than U+0085, U+FFFE or U+FFFF ("the stream
// contains non-printable characters" in captureSegment, PATTERN_NON_PRINTABLE), and refuse a
// quoted scalar holding a C0 control other than a tab (captureSegment's checkJson), and pnpm and
// Yarn stop on those errors. A comment, and a quoted scalar for the other characters, are read.
// The scanners skip a comment's text and read a value as text without telling those places apart,
// so a file with any of these characters anywhere is found here, a false unmodeled where js-yaml
// reads it, and the lines are walked only when it has one.
func yamlUnprintableLine(data []byte) int {
	at := -1
	for index := 0; index < len(data) && at < 0; index++ {
		switch value := data[index]; {
		case value < 0x20 && value != '\t' && value != '\n' && value != '\r', value == 0x7f:
			at = index
		case value == 0xc2 && index+1 < len(data) && data[index+1] >= 0x80 && data[index+1] <= 0x9f &&
			data[index+1] != 0x85:
			at = index
		case value == 0xef && index+2 < len(data) && data[index+1] == 0xbf &&
			(data[index+2] == 0xbe || data[index+2] == 0xbf):
			at = index
		}
	}
	if at < 0 {
		return 0
	}
	number := 0
	for rest := data; len(rest) > 0; {
		_, rest = nextLine(rest)
		number++
		if len(data)-len(rest) > at {
			break
		}
	}
	return number
}

// classicCarriageReturn returns the 1-based line of the first CR not followed by a LF, or 0. Yarn
// writes a LF, or a CR LF after a checkout that converts line ends, and its 1.22.22 lexer reads a
// CR alone differently from a LF in a comment, a string and before indentation (tokenise in
// src/lockfile/parse.js), and falls back to js-yaml, which ends a line at one, when its parser
// fails, so a Classic file with one is not guessed at. Lines are counted at each
// LF, as the CR alone is the first that is not one.
func classicCarriageReturn(data []byte) int {
	for index, character := range data {
		if character == '\r' && (index+1 == len(data) || data[index+1] != '\n') {
			return 1 + bytes.Count(data[:index], []byte("\n"))
		}
	}
	return 0
}

// cutTrailingComment returns a YAML lockfile or install-record line without a comment after its
// content, and whether it had one: a `#` after a space, a tab or a flow collection's closer, not
// a `]` or `}` in a plain scalar, or right after a quoted scalar's closing quote, outside a quoted
// scalar. A quote opens one only where a scalar starts, at the line's content, after a `-`, `?`
// or `:` indicator and a space, or after a flow collection's opener, a comma or a colon inside
// one, or after an anchor there, so a quote inside a plain scalar is text. pnpm and Yarn write no
// such comment and rewrite these files on every install, so the comment is not read exactly: the
// line is read without it, and the file is flagged. A `#` the scan takes for a comment where a
// reader would not only flags the file too, and a reader that meets a comment the scan misses
// refuses the file rather than reading past it.
func cutTrailingComment(line string) (string, bool) {
	cut, found, _ := scanYAMLLine(line)
	return cut, found
}

// scanYAMLLine is cutTrailingComment, and also reports whether the line has an anchor, an alias or
// a tag where a node starts, before any comment, so a `&` inside a plain scalar, as in `a&b`, is
// text. pnpm's writer (js-yaml's dump with noRefs), Yarn's stringifySyml and the install records'
// writers emit none, and read as text one can hide or invent a value, so a lockfile or install
// record with one is refused.
func scanYAMLLine(line string) (cut string, found, property bool) {
	if content := strings.TrimLeft(line, " \t"); content == "" || content[0] == '#' {
		return line, false, false
	}
	// start reports that the next character starts a scalar, and depth counts the flow
	// collections open.
	// closed reports that the previous character closed a flow collection, as a `]` or `}` in a
	// plain scalar does not. node reports that a quoted scalar or a flow collection ended
	// before any spaces or tabs since.
	start, depth, previous, closed, node := true, 0, byte(' '), false, false
	for index := 0; index < len(line); index++ {
		character := line[index]
		separated := index+1 == len(line) || line[index+1] == ' ' || line[index+1] == '\t'
		wasClosed, wasNode := closed, node
		closed, node = false, false
		// In a flow collection, js-yaml ends a plain scalar at a `:` before a flow indicator too
		// (readPlainScalar), and takes a `:` right after a quoted or collection key as the
		// separator (readFlowCollection), so `a:'v` is one plain scalar.
		flowColon := depth > 0 && (wasNode ||
			index+1 < len(line) && strings.IndexByte(",[]{}", line[index+1]) >= 0)
		switch {
		// readFlowCollection skips separation right after `[`, `{`, `,` and a value `:`, so a
		// `#` where a node starts in a flow collection starts a comment too.
		case character == '#' && (previous == ' ' || previous == '\t' || wasClosed ||
			depth > 0 && start):
			return strings.TrimRight(line[:index], " \t"), true, property
		case character == ' ' || character == '\t':
			node = wasNode
		case (character == '"' || character == '\'') && start:
			start = false
			end := quoteEnd(line[index:])
			// The rest of a line inside a quoted scalar that does not close, or closes only past
			// an escape js-yaml refuses, is the scalar's text, so no `#`, `&`, `*` or `!` in it
			// is read, and the line's own checks refuse the escape.
			if end <= 0 {
				return line, false, property
			}
			index, node = index+end, true
			if index+1 < len(line) && line[index+1] == '#' {
				return line[:index+1], true, property
			}
		case (character == '[' || character == '{') && start:
			depth++
		case (character == ']' || character == '}') && depth > 0:
			depth, start, closed, node = depth-1, false, true, true
		case character == ',' && depth > 0, character == ':' && (separated || flowColon):
			start = true
		case (character == '-' || character == '?') && start && separated:
		case character == '&' && start:
			property = true
			// An anchor's name runs to white space or a flow indicator, and the node after it
			// starts a scalar.
			for index+1 < len(line) && strings.IndexByte(" \t,[]{}", line[index+1]) < 0 {
				index++
			}
		case character == '*' && start:
			property = true
			// An alias's name runs to white space or a flow indicator too (readAlias), and the
			// alias is a whole node, so in a flow collection a `:` after it is the separator.
			for index+1 < len(line) && strings.IndexByte(" \t,[]{}", line[index+1]) < 0 {
				index++
			}
			start, node = false, true
		case character == '!' && start:
			property = true
			// A tag is a property too (readTagProperty): a verbatim `!<...>` runs to its `>`, and
			// any other, a named handle's included, to white space, `#` included.
			stop := " \t"
			if index+1 < len(line) && line[index+1] == '<' {
				stop = ">"
			}
			for index+1 < len(line) && strings.IndexByte(stop, line[index+1]) < 0 {
				index++
			}
			// js-yaml skips separation right after a verbatim tag's `>`, so a `#` there starts a
			// comment.
			if stop == ">" && index+1 < len(line) {
				index, closed = index+1, true
			}
		default:
			start = false
		}
		previous = line[index]
	}
	return line, false, property
}

// yamlSeparatorLine reports a line that js-yaml takes as a document separator followed by content:
// `---` or `...` at column 0 before a space or a tab (testDocumentSeparator), with text after them
// that is not a comment, which a comment cut leaves off. js-yaml refuses such a line in a file it
// loads as one document.
func yamlSeparatorLine(line string) bool {
	if !strings.HasPrefix(line, "---") && !strings.HasPrefix(line, "...") {
		return false
	}
	rest := line[3:]
	return rest != "" && (rest[0] == ' ' || rest[0] == '\t') && strings.Trim(rest, " \t") != ""
}

// yamlBlockHeader reports whether a key's value as written, its comment cut, is a block scalar's
// header, `|` or `>` with an optional chomping indicator and an optional indentation indicator
// from 1 to 9 in either order (readBlockScalar at 3.14.1 and 4.1.0), and returns that indicator,
// or 0 when the first content line sets the indentation.
func yamlBlockHeader(raw string) (indicator int, ok bool) {
	if raw == "" || raw[0] != '|' && raw[0] != '>' {
		return 0, false
	}
	rest := strings.TrimLeft(raw[1:], "+-")
	switch {
	case len(raw)-len(rest) > 2:
		return 0, false
	case rest == "":
		return 0, true
	case len(rest) == 1 && rest[0] >= '1' && rest[0] <= '9':
		return int(rest[0] - '0'), len(raw) == 2 || raw[1] == '+' || raw[1] == '-'
	case len(rest) == 2 && rest[0] >= '1' && rest[0] <= '9' && (rest[1] == '+' || rest[1] == '-'):
		return int(rest[0] - '0'), len(raw) == 3
	}
	return 0, false
}

// yamlBlockContent reads a line while a block scalar may be open: key is the indentation of the
// key whose value it is, or -1 when none is, and text the content's indentation, 0 or less until
// the first content line sets it. js-yaml reads a line at least that deep, or blank, as text, and
// ends the scalar at a shallower one, refusing one still deeper than the key, which no mapping
// is at. A comment there ends the scalar too, and the first line after it that is not blank or a
// comment is refused when it is deeper than the key. A line of spaces is
// blank, and one of spaces and a tab is text when its spaces reach the content's indentation, or
// set it as a content line's would, and otherwise ends the scalar as a comment does, as js-yaml
// counts only spaces and then skips the rest of the line as white space (readBlockScalar and
// skipSeparationSpace). content reports a line that is text, which no other check reads.
func yamlBlockContent(line string, key, text *int) (content, refused bool) {
	if *key < 0 {
		return false, false
	}
	rest := strings.TrimLeft(line, " ")
	indent, opened := len(line)-len(rest), *key
	// After a comment that ended the scalar, blank and comment lines are skipped as any are, and
	// the first other line is still refused when it is deeper than the key, where no mapping is.
	if *text == yamlBlockEnded {
		if strings.Trim(rest, " \t") == "" || strings.TrimLeft(rest, " \t")[0] == '#' {
			return false, false
		}
		*key, *text = -1, 0
		return false, indent > opened
	}
	// Until a content line sets the content's indentation, js-yaml raises it to the spaces of
	// any blank line deeper than it, so a later content line shallower than that ends the
	// scalar. Such a blank line's spaces are kept as -*text.
	if rest == "" {
		if *text <= 0 && indent > opened && indent > -*text {
			*text = -indent
		}
		return true, false
	}
	switch {
	case *text > 0 && indent >= *text:
		return true, false
	case *text <= 0 && indent > opened && indent >= -*text:
		*text = indent
		return true, false
	}
	// A comment shallower than the content ends the scalar, wherever it is: js-yaml counts the
	// spaces before it, so one at the key's column or less ends it too (readBlockScalar). A line
	// of spaces and a tab there ends it the same way, and so does a tab before a comment, which
	// skipSeparationSpace skips with the comment.
	if strings.Trim(rest, " \t") == "" || strings.TrimLeft(rest, " \t")[0] == '#' {
		*text = yamlBlockEnded
		return false, false
	}
	*key, *text = -1, 0
	return false, indent > opened
}

// yamlBlockEnded is yamlBlockContent's text after a comment ended the scalar, below any
// indentation's negative.
const yamlBlockEnded = -1 << 30

// yamlBoolean reads a scalar as written as js-yaml's default schema reads a boolean, with null,
// written empty, `~` or `null` in its three cases, as false. ok is false for any other value,
// which pnpm tests for truth.
func yamlBoolean(raw string) (value, ok bool) {
	switch strings.Trim(raw, " \t") {
	case "true", "True", "TRUE":
		return true, true
	case "", "~", "null", "Null", "NULL", "false", "False", "FALSE":
		return false, true
	}
	return false, false
}

// yamlNullScalar reports whether a scalar as written is one js-yaml's default schema reads as null
// and that is not empty: `~` or `null` in its three cases.
func yamlNullScalar(raw string) bool {
	switch strings.Trim(raw, " \t") {
	case "~", "null", "Null", "NULL":
		return true
	}
	return false
}

// lineAt returns the 1-based line of the byte at an offset.
func lineAt(data []byte, offset int64) int {
	offset = max(0, min(offset, int64(len(data))))
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}

// invalidUTF8Line returns the line of the first byte in data that does not start a UTF-8
// sequence, or 0 when data is valid UTF-8. An encoded UTF-16 surrogate, which Go and V8 refuse
// alike, is not UTF-8.
func invalidUTF8Line(data []byte) int {
	if utf8.Valid(data) {
		return 0
	}
	for index := 0; index < len(data); {
		char, size := utf8.DecodeRune(data[index:])
		if char == utf8.RuneError && size == 1 {
			return lineAt(data, int64(index))
		}
		index += size
	}
	return 0
}
