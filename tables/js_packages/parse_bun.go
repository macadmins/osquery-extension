package js_packages

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"hash"
	"hash/maphash"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// parseBun reads the packages of a bun.lock, lockfileVersion 0 to 3. Bun writes `packages` and
// `workspaces` the same way in versions 1 to 3: version 2 adds checks Bun makes when it reads the
// file, and version 3, which Bun writes when `overrides` has scoped rules, allows an object as an
// `overrides` value. `configVersion`, which Bun 1.4 adds, `trustedDependencies`, `overrides`,
// `catalog` and `catalogs` change no row and are checked only for what Bun refuses (bunTopLevel).
// Version 0, which Bun 1.1.39 to 1.1.45 write, also writes each member's declarations as the
// second element of its `name@workspace:path` entry, which is where Bun's reader reads them for
// that version, and it binds none of them to a package when it reads the file, so a version 0
// file with a member, in `workspaces` or as a `workspace:` entry, is not modeled.
//
// A registry package's entry is `[identifier, registry, metadata, integrity]`: the identifier is
// `name@version`, or `name@npm:real@version` for an alias, the registry is the registry's URL
// when it is not the default and an empty string otherwise, and the integrity is the fourth
// element, an empty string when Bun has none. A package fetched from git, a tarball or a path
// has an entry whose identifier names where it comes from, with no semantic version, so it is
// skipped and not counted. A registry identifier whose version is not a semantic version is
// counted. A workspace member, `name@workspace:path`, is the project's own code, and
// `name@root:` is the project itself, `@root:` for a project with no name, so neither is listed.
// A package the workspace under the empty key declares is direct_root, and one only another
// workspace declares is direct_workspace. The root's declarations match the top-level key of the
// package's name. A workspace whose copy of a dependency differs from the
// top-level one has it under `<workspace package name>/<dependency>`, or under `./<workspace
// package name>/<dependency>` when the top-level key of the workspace's name is not the workspace,
// so a member's declaration matches that nested key when it exists, and the top-level key
// otherwise. Bun binds a required peer by version, so a file with one is read only where
// bunPeersBound finds that binding the same as the tree's. The metadata object,
// the third element, has `"hasInstallScript": true` for a package with an install
// script. Bun 1.1.39 through 1.4.3 never write the key, and 1.4.4 and later write it only when
// true, under the same lockfileVersion values, so a package without it is not known to lack an
// install script.
//
// `patchedDependencies` maps `name@version` to the patch file Bun applies to that package, and Bun
// writes it in every lockfileVersion, from 1.1.39 (bun.lock.zig) to 1.4.5 (bun.lock.rs), keyed by
// the package's own name and its resolution's text, the version for a registry package. A listed
// package with an entry there whose path is plain, as bunPatchPathPlain reads it, is patched, one
// with any other path has patched NULL, and one without is not.
//
// The file is checked as JSON first, and for a form Bun's JSON reader reads that JSON does not
// (bunReaderForm). It is then read only in the forms Bun's writer emits (bunWriterForm), and any
// other form, one Bun's reader refuses included, is not modeled. Each `packages` entry and each
// declared name is then read on its own, at most maxRecordsPerFile of each, so the memory a parse
// takes does not grow with the number of records in the file.
func parseBun(data []byte) parseResult {
	written := data
	data = devclients.StripBOM(data)
	breakDiffers, emptyElement := jsoncForms(data)
	if breakDiffers {
		return parseResult{FormUnmodeled: true}
	}
	stripped, terminated := devclients.StripJSONC(data)
	syntax, refused := parseResult{Malformed: true}, emptyElement || !terminated
	if !refused {
		syntax, refused = malformedJSON(stripped)
	}
	if refused {
		// Bun's reader refuses the file only when it has none of the forms bunReaderForm finds, and
		// reads one nested deeper than maxJSONDepth, which its writer never nests, as deep as its
		// thread's stack allows (StackCheck in json_stage2.rs at bun-v1.4.5). So a deep file that is
		// valid JSON is not modeled, as refusedJSON says, and so is one past the depth Go's decoder
		// checks whose strings and brackets close.
		if at := bunReaderForm(data); at >= 0 {
			return parseResult{FormUnmodeled: true, ErrorLine: lineAt(data, int64(at))}
		}
		if terminated && !emptyElement && jsonTooDeep(stripped) &&
			(json.Valid(stripped) || jsonDeeperThan(stripped, decoderMaxDepth) && jsonClosed(stripped)) {
			return parseResult{FormUnmodeled: true}
		}
		return syntax
	}
	var versionRaw, workspacesRaw, packagesRaw, patchesRaw []byte
	var top bunTopLevel
	// A top-level key with an unpaired surrogate escape, which jsonKey refuses, names none of
	// these, as Bun's reader decodes the escape to its own code point and keeps the key apart
	// from every name read here (push_codepoint in json_stage2.rs at bun-v1.4.5). Bun's writer
	// writes no such key, so bunWriterForm withholds the file, after the version is checked.
	jsonMembers(stripped, func(key string, value []byte) bool {
		// Bun's JSON parser keeps every member of a repeated key, and its lockfile reader takes the
		// first (Expr::as_property in ast/expr.rs at bun-v1.4.5, Object.asProperty in js_ast.zig
		// before), so the first lockfileVersion is the one its version check reads. Bun's writer
		// writes each key once, so any other repeated key is not modeled.
		var slot *[]byte
		switch key {
		case "lockfileVersion":
			slot = &versionRaw
		case "workspaces":
			slot = &workspacesRaw
		case "packages":
			slot = &packagesRaw
		case "patchedDependencies":
			slot = &patchesRaw
		case "overrides":
			slot = &top.overrides
		case "catalog":
			slot = &top.catalog
		case "catalogs":
			slot = &top.catalogs
		}
		if slot != nil && *slot == nil {
			*slot = value
		}
		return true
	})
	if !jsonObject(stripped) || jsonNull(versionRaw) {
		return parseResult{Malformed: true}
	}
	// Bun's reader takes any number with no fraction from 0 to 4294967295 as the version and
	// refuses any other value ("Invalid lockfile version" in bun.lock.rs at bun-v1.4.5), and its
	// writer writes an integer, so a version written with a fraction or an exponent, such as `1.0`
	// or `1e0`, is not modeled.
	if jsonNumber(versionRaw) && !jsonPlainInteger(versionRaw) {
		var value float64
		if json.Unmarshal(versionRaw, &value) == nil && value >= 0 && value <= math.MaxUint32 &&
			value == math.Trunc(value) {
			return parseResult{FormUnmodeled: true}
		}
		return parseResult{Malformed: true}
	}
	// An integer outside 0 to 4294967295, which Bun refuses as an invalid version before it
	// compares the version with the ones it reads ("Unsupported lockfile version"), is malformed,
	// and one too long for an int64 is outside that range too.
	var versionNumber int64
	if json.Unmarshal(versionRaw, &versionNumber) != nil || versionNumber < 0 || versionNumber > math.MaxUint32 {
		return parseResult{Malformed: true}
	}
	if versionNumber > 3 {
		return parseResult{Unsupported: true}
	}
	lockfileVersion := int(versionNumber)
	if at := bunWriterForm(written, lockfileVersion); at >= 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(written, int64(at))}
	}
	var budget recordBudget
	topUndecided := top.undecided(&budget)
	// packages are the first maxRecordsPerFile entries, as raw slices of the file, each key once,
	// as bunWriterForm checks.
	packages := make(map[string][]byte)
	jsonMembers(packagesRaw, func(key string, value []byte) bool {
		if !budget.record() {
			return false
		}
		packages[key] = value
		return true
	})
	// declared and rootDeclared are by `packages` key, and peers are the required peers the
	// workspaces declare, which bunPeersBound checks once every package is read.
	declared := make(map[string]string)
	rootDeclared := make(map[string]bool)
	var peers []bunPeer
	// unbound are the required dependencies of the root and of linked members that no `packages`
	// key binds, which bind only to a member of their name, checked once every member is read.
	var unbound []string
	workspaces, ok := 0, true
	// identifiers are the identifiers bunWorkspaceLink decoded, by `packages` key, so a name that
	// many workspaces have is decoded once.
	identifiers := make(map[string]string)
	// unmodeledWorkspace marks a workspace Bun reads in a form not modeled here: a version
	// bunWorkspaceVersion does not read, a member in a version 0 file, a member whose name is
	// longer than a package name, a declared name bunDeclarations does not match, a member after a
	// refused one whose name is not compared, or a member whose name an earlier member has. Bun's
	// reader keeps the last member of each name (member_rows in
	// bun.lock.rs at bun-v1.4.5), where every member's declarations would count here, and its
	// writer writes each name once.
	unmodeledWorkspace := false
	// memberRefused marks a member whose declarations Bun's reader refuses, and repeatedMember a
	// member whose name an earlier member has. Bun reads only the declarations of the last member of
	// a name, so a refused member refuses the file only when no member's name repeats, and with a
	// repeat whether the refused one is replaced is not modeled. refusalUndecided marks a member
	// after a refused one whose name the spent name budget left uncompared, which can be the
	// refused member's name, so whether Bun reads the refused declarations is not known either.
	memberRefused, repeatedMember, refusalUndecided := false, false, false
	// memberNames holds the hash of each member's name, so the set costs no copy of a long name,
	// and two names that share one only leave the file not modeled. Each name kept is a declared
	// name from budget, so a file of many members keeps a bounded set, and once the names are
	// spent the file is truncated and no later name is compared.
	seed, memberNames := maphash.MakeSeed(), make(map[uint64]struct{})
	// members are the members whose names memberNames keeps, by their path, the workspaces key, with
	// whether Bun finds each linked, and membersPartial marks a member left out past the name
	// budget, or a path two members have, so a path members does not have may be a member's.
	members, membersPartial := make(map[string]bunMember), false
	if !jsonNull(workspacesRaw) {
		// Bun's reader refuses a second workspace under the empty key ("Duplicate root package"
		// in bun.lock.rs at bun-v1.4.5).
		sawRoot := false
		jsonMembers(workspacesRaw, func(workspaceKey string, workspace []byte) bool {
			if workspaceKey == "" {
				if sawRoot {
					ok = false
					return false
				}
				sawRoot = true
			}
			// Bun's reader refuses a workspace that is not an object, null included.
			if workspace[0] != '{' {
				ok = false
				return false
			}
			fields := readBunWorkspace(workspace)
			name, read, modeled := fields.identity(workspaceKey)
			if !read {
				ok = false
				return false
			}
			unmodeledWorkspace = unmodeledWorkspace || !modeled
			// Bun's reader joins a member's name and each dependency in a path buffer whose size
			// differs by platform, and refuses a pair that does not fit ("Workspace and dependency
			// name too long" in bun.lock.rs at bun-v1.4.5), so a member whose name is longer than a
			// package name is not modeled, and its name is not joined. The root's name is never
			// joined, as its declarations match the top-level keys.
			if workspaceKey != "" && len(name) > maxNameLen {
				unmodeledWorkspace = true
			}
			named := workspaceKey != "" && budget.name()
			if named {
				hash := maphash.String(seed, name)
				_, repeated := memberNames[hash]
				repeatedMember = repeatedMember || repeated
				unmodeledWorkspace = unmodeledWorkspace || repeated
				memberNames[hash] = struct{}{}
			} else if workspaceKey != "" && memberRefused {
				refusalUndecided, unmodeledWorkspace = true, true
			}
			workspaces++
			// Bun's reader reads a version 0 member's declarations from its `packages` entry, not
			// from `workspaces`, and never binds them to a package when it reads the file
			// (`lockfile_version != Version::V0` in bun.lock.rs at bun-v1.4.5), so which package
			// each names is not in the file.
			if lockfileVersion == 0 && workspaceKey != "" {
				unmodeledWorkspace = true
				return true
			}
			// Bun 1.4.4 and later key the copies of a workspace whose name a root dependency took, so
			// that the top-level key of that name is not the workspace's own entry, under
			// `./<workspace name>/`, and its reader looks a declaration up there and then at the top
			// level (Tree.rs and bun.lock.rs at bun-v1.4.5). Any other workspace's copies are under
			// `<workspace name>/`.
			prefix := name + "/"
			if workspaceKey != "" {
				linked, modeled := bunWorkspaceLink(packages, identifiers, name, workspaceKey)
				if !modeled {
					unmodeledWorkspace = true
					return true
				}
				_, repeatedPath := members[workspaceKey]
				membersPartial = membersPartial || !named || repeatedPath
				if named {
					members[workspaceKey] = bunMember{name: name, linked: linked}
				}
				if !linked {
					prefix = "./" + prefix
				}
			}
			var required []string
			accepted, namesModeled := bunDeclarations(workspaceKey, name, prefix, fields, packages,
				declared, rootDeclared, &peers, &unbound, &required, top.plainPeer, &budget)
			unmodeledWorkspace = unmodeledWorkspace || !namesModeled
			if member, found := members[workspaceKey]; workspaceKey != "" && found && !member.linked {
				member.required = required
				members[workspaceKey] = member
			}
			if workspaceKey == "" {
				ok = accepted
				return ok
			}
			// The members after a refused one are still read for their names and the root.
			memberRefused = memberRefused || !accepted
			return true
		})
	}
	if !ok || memberRefused && !repeatedMember && !refusalUndecided {
		return parseResult{Malformed: true}
	}
	// Bun's reader puts each member under its name, from lockfileVersion 1, and refuses the file
	// for a required dependency of the root or of a linked member that binds to no `packages` key
	// and no member (dependency_resolution_failure in bun.lock.rs at bun-v1.4.5). The check needs
	// every key and every member's name, so it is skipped when a cap cut either, and when a member's
	// name repeats, as Bun binds only the last such member's declarations.
	if !budget.recordsSpent && !budget.namesSpent && !repeatedMember {
		for _, dependency := range unbound {
			if _, member := memberNames[maphash.String(seed, dependency)]; lockfileVersion == 0 || !member {
				return parseResult{Malformed: true}
			}
		}
	}
	patches, patchesPartial := bunPatches(patchesRaw, &budget)
	if unmodeledWorkspace || topUndecided {
		return parseResult{FormUnmodeled: true}
	}
	if bunRowsDiffer(packages) {
		return parseResult{FormUnmodeled: true}
	}
	gathered := newCollector(strconv.Itoa(lockfileVersion))
	gathered.wideNumbers = true
	copies := bunPeerCopies(peers)
	// Bun's reader binds each required dependency of every entry but the root's and a linked
	// member's from the entry's key, and refuses the file for one that binds to nothing
	// (dependency_resolution_failure in bun.lock.rs at bun-v1.4.5). The check needs every key and
	// every member's name, so it is skipped as the root's is.
	var binder *bunBinder
	if !budget.recordsSpent && !budget.namesSpent && !repeatedMember {
		binder = &bunBinder{packages: packages, memberNames: memberNames, seed: seed,
			membersBind: lockfileVersion > 0, work: int64(len(data))*bunBindWorkPerByte + 1<<20}
	}
	for _, key := range sortedKeys(packages) {
		found, ok := bunCandidate(key, packages[key], lockfileVersion)
		if !ok {
			gathered.drop()
			continue
		}
		if found.unmodeled {
			return parseResult{FormUnmodeled: true}
		}
		if binder != nil && found.info != nil {
			switch binder.row(key, found.info, nil) {
			case bunBindRefused:
				return parseResult{Malformed: true}
			case bunBindUndecided:
				return parseResult{FormUnmodeled: true}
			}
		}
		if found.skip {
			// A version 0 workspace entry has the member's declarations, which Bun's reader
			// requires and does not bind, as for a member in `workspaces`.
			if lockfileVersion == 0 && strings.HasPrefix(found.version, "workspace:") {
				return parseResult{FormUnmodeled: true}
			}
			if path, isWorkspace := strings.CutPrefix(found.version, "workspace:"); isWorkspace {
				switch bunWorkspaceAlias(key, path, members, membersPartial) {
				case bunAliasRefused:
					return parseResult{Malformed: true}
				case bunAliasUnmodeled:
					return parseResult{FormUnmodeled: true}
				}
				// Bun's reader binds the declarations of a member that is not linked from its
				// `./<name>` entry, the one key such a member's entry is read at.
				if member := members[path]; binder != nil && !member.linked && key == "./"+member.name {
					switch binder.row(key, nil, member.required) {
					case bunBindRefused:
						return parseResult{Malformed: true}
					case bunBindUndecided:
						return parseResult{FormUnmodeled: true}
					}
				}
			}
			continue
		}
		copies.add(found.name, packages[key])
		// Past the cap a later path of a listed key can still replace the one read, so a partial
		// read leaves a listed package's patch unknown too.
		if plain, listed := patches[found.name+"@"+found.version]; listed {
			found.patch, found.patchUnknown = "bun", !plain || patchesPartial
		} else if patchesPartial {
			found.patchUnknown = true
		}
		if workspaces > 0 {
			// Any other nested key has a version another package needs and is nobody's
			// declaration.
			found.relationship = relationshipIndirect
			if depType, direct := declared[key]; direct {
				found.relationship, found.dependencyType = relationshipDirectWorkspace, depType
				if rootDeclared[key] {
					found.relationship = relationshipDirectRoot
				}
			}
		}
		gathered.add(found.candidate)
	}
	if bound, _ := bunPeersBound(peers, copies, packages, func(peer string) bool {
		_, member := memberNames[maphash.String(seed, peer)]
		return member
	}); !bound {
		return parseResult{FormUnmodeled: true}
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// bunRowsDiffer reports whether two `packages` rows that Bun's reader takes for one package differ
// in what Bun's writer writes alike for every path of one package. Bun's reader keeps the first row
// in the file of each name and resolution, and binds and reports that row's dependencies,
// integrity and install-script mark at every later path of it (append_package_dedupe in
// lockfile.rs and the loop over pkg_rows in bun.lock.rs at bun-v1.4.5), where the table reads each
// row's own. Bun's writer writes every path of one package from that package, apart from
// `bundled`, which is the path's own dependency's, and `optionalPeers`, which adds the required
// peers that path does not bind (write_package_info_object in bun.lock.rs), so rows that also
// differ in anything else are not modeled, and rows alike but for those two read as Bun reads
// them. A registry version is one resolution whatever its build metadata, as Bun's semver equality
// leaves that out (Version::eql in semver/Version.rs), and any other identifier is compared as
// written, as Bun's writer writes one identifier for one package. Each row is read once into a
// SHA-256 digest of its elements, with `bundled` and `optionalPeers` left out of its metadata, so
// the check takes time in proportion to the file's size, and the first 16 bytes of the digest are
// kept per resolution, which no crafted pair of rows shares without about 2^64 tries.
func bunRowsDiffer(packages map[string][]byte) bool {
	seed := maphash.MakeSeed()
	digests := make(map[uint64][bunDigestSize]byte, len(packages))
	hasher := sha256.New()
	var full [sha256.Size]byte
	var digest [bunDigestSize]byte
	for _, raw := range packages {
		identifier := bunIdentifier(raw)
		// bunCandidate counts a row whose first element is not an identifier string.
		if identifier == nil {
			continue
		}
		group := bunResolutionGroup(seed, identifier)
		hasher.Reset()
		bunRowDigest(hasher, raw)
		copy(digest[:], hasher.Sum(full[:0]))
		if earlier, seen := digests[group]; seen {
			if earlier != digest {
				return true
			}
			continue
		}
		digests[group] = digest
	}
	return false
}

// bunResolutionGroup returns the hash of the package bunResolution reads from an identifier. Two
// identifiers that share a hash only compare their rows, which then differ, so the file is not
// modeled.
func bunResolutionGroup(seed maphash.Seed, identifier []byte) uint64 {
	var group maphash.Hash
	group.SetSeed(seed)
	name, spec := bunResolution(identifier)
	_, _ = group.Write(name)
	_ = group.WriteByte(0)
	_, _ = group.Write(spec)
	return group.Sum64()
}

// bunResolution returns the package an identifier as written names to Bun's reader: its name and
// its resolution, a registry version without its build metadata. No escape Bun writes stands for
// an `@`, so the identifier is read as written, and one with no `@` is all name.
func bunResolution(identifier []byte) (name, spec []byte) {
	start := 0
	if bytes.HasPrefix(identifier, []byte("@")) {
		start = 1
	}
	at := bytes.IndexByte(identifier[start:], '@')
	if at < 0 {
		return identifier, nil
	}
	name, spec = identifier[:start+at], identifier[start+at+1:]
	// A version that ends as a tarball's name is read as a path, as bunCandidate reads it.
	if versionRe.Match(spec) && !bunTarballEndingBytes(spec) {
		if plus := bytes.IndexByte(spec, '+'); plus >= 0 {
			spec = spec[:plus]
		}
	}
	return name, spec
}

// bunDigestSize is the bytes of a row's SHA-256 digest bunRowsDiffer keeps.
const bunDigestSize = 16

// bunDigestSeparator ends each element and member written to a row's digest. Valid JSON has no
// raw zero byte, so no element runs into the next.
var bunDigestSeparator = []byte{0}

// bunRowDigest writes to hasher each element of a `packages` row, and of an object element each
// member but `bundled` and `optionalPeers`, each followed by bunDigestSeparator.
func bunRowDigest(hasher hash.Hash, raw []byte) {
	jsonElements(raw, func(element []byte) bool {
		if element[0] == '{' {
			jsonRawMembers(element, func(rawKey, value []byte) bool {
				if string(rawKey) == `"bundled"` || string(rawKey) == `"optionalPeers"` {
					return true
				}
				_, _ = hasher.Write(rawKey)
				_, _ = hasher.Write(bunDigestSeparator)
				_, _ = hasher.Write(value)
				_, _ = hasher.Write(bunDigestSeparator)
				return true
			})
		} else {
			_, _ = hasher.Write(element)
		}
		_, _ = hasher.Write(bunDigestSeparator)
		return true
	})
}

// bunTarballEndingBytes is bunTarballEnding for an ASCII text, without a copy.
func bunTarballEndingBytes(text []byte) bool {
	ends := func(suffix string) bool {
		if len(text) < len(suffix) {
			return false
		}
		for index, char := range text[len(text)-len(suffix):] {
			if 'A' <= char && char <= 'Z' {
				char += 'a' - 'A'
			}
			if char != suffix[index] {
				return false
			}
		}
		return true
	}
	return ends(".tgz") || ends(".tar.gz") || ends(".tar")
}

// bunBind is what bunBinder finds for an entry.
type bunBind int

const (
	// bunBindBound is every required dependency bound.
	bunBindBound bunBind = iota
	// bunBindRefused is a required dependency Bun's reader binds to nothing, or a key it refuses
	// as it binds one.
	bunBindRefused
	// bunBindUndecided is a check the work cap stopped.
	bunBindUndecided
)

// bunBindWorkPerByte is the work a bunBinder may charge, in bytes of keys tried, for each byte of
// the file, so the check takes time in proportion to the file's size however deep its keys.
const bunBindWorkPerByte = 16

// bunBinder checks the required dependencies of `packages` entries as the loop over pkg_rows in
// bun.lock.rs at bun-v1.4.5 binds them. A dependency binds to a `packages` key or, from
// lockfileVersion 1, to a member's name, which the reader puts in the same map. work is what is
// left of the work cap, and buffer holds the keys tried.
type bunBinder struct {
	packages    map[string][]byte
	memberNames map[uint64]struct{}
	seed        maphash.Seed
	membersBind bool
	work        int64
	buffer      []byte
}

// row checks the entry at key: each name in the first `dependencies` and the first
// `devDependencies` of its metadata, info, apart from a `catalog:` range, which the reader strips
// from a package's dependency and leaves unbound (CatalogMap::strip_reference), and each of
// required, the required dependencies of a member that is not linked, catalog ranges included, as
// a member's are not stripped. An optional dependency and a peer may stay unbound. The names are
// read in place, and a name with an escape is decoded.
func (binder *bunBinder) row(key string, info []byte, required []string) bunBind {
	verdict := bunBindBound
	exists := func(candidate []byte) bool {
		if binder.packages[string(candidate)] != nil {
			return true
		}
		_, member := binder.memberNames[maphash.Bytes(binder.seed, candidate)]
		return binder.membersBind && member
	}
	bind := func(dependency []byte) bool {
		found, refused, spent := bunResolve(key, dependency, &binder.buffer, exists, &binder.work)
		switch {
		case spent:
			verdict = bunBindUndecided
		case refused || !found:
			verdict = bunBindRefused
		}
		return verdict == bunBindBound
	}
	for _, dependency := range required {
		if !bind([]byte(dependency)) {
			return verdict
		}
	}
	if info == nil {
		return verdict
	}
	var seen [2]bool
	jsonRawMembers(info, func(rawKey, value []byte) bool {
		group, decoded := rawKey[1:len(rawKey)-1], true
		if bytes.IndexByte(rawKey, '\\') >= 0 {
			var text string
			text, decoded = jsonKey(rawKey)
			group = []byte(text)
		}
		slot := -1
		switch {
		case !decoded:
		case string(group) == "dependencies":
			slot = 0
		case string(group) == "devDependencies":
			slot = 1
		}
		if slot < 0 || seen[slot] {
			return true
		}
		seen[slot] = true
		jsonRawMembers(value, func(rawName, rawRange []byte) bool {
			rangeText := rawRange[1 : len(rawRange)-1]
			if bytes.IndexByte(rawRange, '\\') >= 0 {
				var text string
				if json.Unmarshal(rawRange, &text) != nil {
					return true
				}
				rangeText = []byte(text)
			}
			if bytes.HasPrefix(bytes.TrimLeft(rangeText, " \t\n\r"), []byte("catalog:")) {
				return true
			}
			name := rawName[1 : len(rawName)-1]
			if bytes.IndexByte(rawName, '\\') >= 0 {
				text, _ := jsonKey(rawName)
				name = []byte(text)
			}
			return bind(name)
		})
		return verdict == bunBindBound
	})
	return verdict
}

// bunResolve walks the keys Bun's reader tries for a dependency of the `packages` entry at path,
// as find_resolution in bun.lock.rs at bun-v1.4.5 does: the path, a slash and the name, then the
// name under each package above the path, a scoped package's two segments taken as one, and last
// the name alone. It reports whether a key exists, and refused when the walk meets a path the
// reader refuses as an invalid package key, such as one with an `@` inside a segment. Each key
// tried is charged its length to work, and spent reports a walk the work stopped. buffer is
// reused for the keys, so a walk allocates nothing once it is long enough.
func bunResolve(path string, dependency []byte, buffer *[]byte, exists func([]byte) bool,
	work *int64) (found, refused, spent bool) {
	key := append(append((*buffer)[:0], path...), '/')
	defer func() { *buffer = key }()
	offset := len(path) + 1
	for {
		key = append(key[:offset], dependency...)
		if *work -= int64(len(key)); *work < 0 {
			return false, false, true
		}
		if exists(key) {
			return true, false, false
		}
		if offset == 0 {
			return false, false, false
		}
		// The text before the slash that ends at offset is the path's.
		above := path[:offset-1]
		slash := strings.LastIndexByte(above, '/')
		if slash < 0 {
			offset = 0
			continue
		}
		at := strings.LastIndexByte(above, '@')
		if at < 0 {
			offset = slash + 1
			continue
		}
		if at > slash {
			return false, true, false
		}
		nextSlash := strings.LastIndexByte(path[:slash], '/')
		switch {
		case nextSlash < 0 && at != 0:
			return false, true, false
		case nextSlash < 0:
			offset = 0
		case nextSlash > at:
			offset = slash + 1
		case nextSlash+1 != at:
			return false, true, false
		default:
			offset = at
		}
	}
}

// bunPeer is a required peer a workspace declares: the name, and the `packages` key the
// declaration matches by the tree.
type bunPeer struct{ name, key string }

// bunCopies holds, for each name a required peer has, the first registry entry of that name read,
// as a slice of the file, and whether a later one is of another package.
type bunCopies map[string]*struct {
	first    []byte
	distinct bool
}

// bunPeerCopies starts the set of copies for the names peers have.
func bunPeerCopies(peers []bunPeer) bunCopies {
	copies := make(bunCopies, len(peers))
	for _, peer := range peers {
		copies[peer.name] = nil
	}
	return copies
}

// add records a registry entry, raw, of the package named name, when a required peer has that
// name.
func (copies bunCopies) add(name string, raw []byte) {
	held, wanted := copies[name]
	switch {
	case !wanted:
	case held == nil:
		copies[name] = &struct {
			first    []byte
			distinct bool
		}{first: raw}
	case !bunSamePackage(held.first, raw):
		held.distinct = true
	}
}

// bunSamePackage reports whether two `packages` rows are of one package to Bun's reader, by their
// identifiers. bunRowsDiffer has then checked that the rows are alike but for `bundled` and
// `optionalPeers`, which Bun writes per path: a package that bundles a copy of what a peer names
// has a `bundled` row beside the top one (write_package_info_object in bun.lock.rs and Tree.rs at
// bun-v1.4.5).
func bunSamePackage(first, second []byte) bool {
	firstName, firstSpec := bunResolution(bunIdentifier(first))
	secondName, secondSpec := bunResolution(bunIdentifier(second))
	return bytes.Equal(firstName, secondName) && bytes.Equal(firstSpec, secondSpec)
}

// bunIdentifier returns the first element of a `packages` row, as written without its quotes, or
// nil when it is no string.
func bunIdentifier(raw []byte) []byte {
	var identifier []byte
	jsonElements(raw, func(element []byte) bool {
		identifier = element
		return false
	})
	if len(identifier) < 2 || identifier[0] != '"' {
		return nil
	}
	return identifier[1 : len(identifier)-1]
}

// bunPeersBound reports whether Bun binds every required peer to the package at the key the table
// matches it to. Bun's reader binds a required peer of the root or a member to a member of that
// name whose version the range satisfies, then to the first package of that name, in the order Bun
// keeps them, whose version satisfies it, and only then to the key the tree gives
// (resolve_peer_dep_version_based and version_based_peer_range in bun.lock.rs at bun-v1.4.5), and
// the table does not evaluate a range. So the binding is the tree's only when no member has the
// name and every registry entry of that name is of the package at the tree's key (bunSamePackage),
// which Bun reads once, or there is none, and a file with any other required peer is not modeled. A registry entry is the only kind whose version a plain range can satisfy
// (satisfies_dependency_version in resolution.rs at bun-v1.4.5). Each name and key is compared
// once, so many peers that match one long entry cost its length once. It also returns the number
// of comparisons made, which the tests read.
func bunPeersBound(peers []bunPeer, copies bunCopies, packages map[string][]byte,
	member func(string) bool) (bound bool, comparisons int) {
	compared := make(map[bunPeer]bool)
	for _, peer := range peers {
		if member(peer.name) {
			return false, comparisons
		}
		held := copies[peer.name]
		if held == nil || compared[peer] {
			continue
		}
		comparisons++
		if at := packages[peer.key]; held.distinct || at == nil || !bunSamePackage(at, held.first) {
			return false, comparisons
		}
		compared[peer] = true
	}
	return true, comparisons
}

// bunPatches returns the `name@version` keys of a bun.lock's `patchedDependencies`, which
// bunWriterForm checks is an object of strings with no key twice, each counted as a declared name,
// and reports partial when the name cap stopped the read. A key's value is true when its patch
// path is plain, as bunPatchPathPlain reads it, and false otherwise, such as an empty path, `.`,
// `patches/` or `C:\p.patch`: Bun fails the install for a path that names a directory, so such a
// key does not say a patch applied. A key longer than a package name, `@` and a version cannot
// name a listed package and is not kept, but is counted.
func bunPatches(raw []byte, budget *recordBudget) (patches map[string]bool, partial bool) {
	patches = make(map[string]bool)
	jsonMembersEscaped(raw, func(key string, escaped bool, value []byte) bool {
		// Every key is charged, an oversized one, which is not kept, included.
		if !budget.name() {
			partial = true
			return false
		}
		if len(key) <= maxNameLen+1+maxVersionLen {
			var patchPath string
			// Bun hashes the key it reads (StringBuilder::string_hash of row.key in bun.lock.rs),
			// and a key written with an escape may not be hashed as the decoded text the table
			// compares, so its patch is withheld.
			patches[key] = !escaped && json.Unmarshal(value, &patchPath) == nil &&
				bunPatchPathPlain(patchPath)
		}
		return true
	})
	return patches, partial
}

// bunTopLevel has the first of each top-level member of a bun.lock that Bun's reader checks
// before `workspaces` and that changes no row and whose values the table checks: `overrides`,
// `catalog` and `catalogs`.
type bunTopLevel struct {
	overrides, catalog, catalogs []byte
	// sourced names each catalog entry whose value has a `:`, a `/` or an escape, as undecided
	// reads them. Its value can name another package or a source, and any other is a range of the
	// package of its own name.
	sourced map[bunCatalogEntry]bool
}

// bunCatalogEntry is a package's entry in a catalog. The catalog's name is empty for `catalog` and
// for the one named `default`, each of which Bun reads for the other's name when its own has no
// entry (locate in CatalogMap.rs at bun-v1.4.5).
type bunCatalogEntry struct{ catalog, name string }

// bunCatalogEntryOf returns the entry of a package in the catalog named as written.
func bunCatalogEntryOf(catalog, name string) bunCatalogEntry {
	if catalog == "default" {
		catalog = ""
	}
	return bunCatalogEntry{catalog, name}
}

// plainPeer reports whether the range of a required peer, as written without its quotes, is one of
// versions of the package of the peer's own name, which bunPeersBound checks. Bun reads a
// `catalog:` peer's range from the catalog, whose name it trims (resolve_range in CatalogMap.rs and
// parse_with_tag in dependency.rs at bun-v1.4.5), and binds one with no entry there by the tree, as
// its range matches no package. A range with another `:`, a `/` or an escape can be an alias or a
// source.
func (top bunTopLevel) plainPeer(name string, rangeText []byte) bool {
	catalog, found := bytes.CutPrefix(rangeText, []byte("catalog:"))
	if found && bytes.IndexByte(catalog, '\\') < 0 {
		return !top.sourced[bunCatalogEntryOf(strings.Trim(string(catalog), " \t\n\r\v\f"), name)]
	}
	return !bytes.ContainsAny(rangeText, `:/\`)
}

// undecided reports whether the table cannot tell if Bun's reader refuses the file for one of
// top's members, as parse_into_binary_lockfile in bun.lock.rs at bun-v1.4.5 reads them, in the
// forms bunWriterForm checks. Each catalog name is a declared name from budget.
//
//   - Bun parses each `overrides` string as a dependency version and each key of an object value,
//     and each key in it other than `.`, as a package name with an optional range
//     (put_lockfile_rule in OverrideMap.rs and parse_package_segment in override_selector.rs), and
//     refuses one it cannot parse, so a value or key outside the forms bunVersionParses and
//     bunSelectorKey take is undecided.
//   - Bun parses each value of `catalog` and of each `catalogs` catalog as a dependency version,
//     and refuses a name twice in one catalog ("Duplicate catalog entry" in parse_catalog), which
//     bunWriterForm checks. A value bunVersionParses does not take is undecided, and so is a name
//     past the declared-name cap.
func (top *bunTopLevel) undecided(budget *recordBudget) bool {
	undecided := false
	jsonMembers(top.overrides, func(key string, value []byte) bool {
		if value[0] == '"' {
			undecided = undecided || !bunVersionParses(value)
			return true
		}
		undecided = undecided || !bunSelectorKey(key)
		jsonMembers(value, func(child string, version []byte) bool {
			undecided = undecided || child != "." && !bunSelectorKey(child) || !bunVersionParses(version)
			return true
		})
		return true
	})
	top.sourced = make(map[bunCatalogEntry]bool)
	catalog := func(catalogName string, entries []byte) {
		jsonMembers(entries, func(name string, value []byte) bool {
			parses := bunVersionParses(value)
			// Past the name cap a name makes the file undecided, but every value is still checked.
			charged := !budget.namesSpent && budget.name()
			undecided = undecided || !parses || !charged
			if charged && bytes.ContainsAny(value, `:/\`) {
				top.sourced[bunCatalogEntryOf(catalogName, name)] = true
			}
			return true
		})
	}
	catalog("", top.catalog)
	jsonMembers(top.catalogs, func(name string, entries []byte) bool {
		catalog(name, entries)
		return true
	})
	return undecided
}

// bunVersionParses reports whether Bun parses a raw JSON string as a dependency version for
// certain, as dependency::parse and Tag::infer in dependency.rs at bun-v1.4.5 read it. Bun returns
// a version for every text with no `:` and no `/`, which it infers as a range, a dist-tag or a
// local tarball or folder path, for every text starting with `catalog:`, `workspace:`, `link:` or
// `file:`, and for an `npm:` alias whose name has no `://` and whose part after the name's `@` has
// no `:` or `/` and does not start with `.`, which Bun infers as a folder path and refuses with the
// `npm` protocol. It refuses
// a folder or tarball path with a `:` that does not start with `file:`, a URL with another scheme
// than http or https that it infers as a tarball, and a GitHub source whose URL it cannot take
// apart, so of the texts with a `:` or a `/` only the forms bunSourceParses takes are read. A value
// with a backslash, whose escape can stand for any of those, is not taken.
func bunVersionParses(raw []byte) bool {
	text := raw[1 : len(raw)-1]
	if bytes.IndexByte(text, '\\') >= 0 {
		return false
	}
	for _, prefix := range bunParsedVersionPrefixes {
		if bytes.HasPrefix(text, []byte(prefix)) {
			return true
		}
	}
	if target, alias := bytes.CutPrefix(text, []byte("npm:")); alias {
		scope := 0
		if len(target) > 0 && target[0] == '@' {
			scope = 1
		}
		at := bytes.IndexByte(target[scope:], '@')
		if at < 0 {
			return true
		}
		// Bun infers the tag from the part after the `@` and then parses the whole text with it,
		// so with a name that has `://`, a part it infers as a tarball, such as `foo.tgz`, is
		// refused (parse_with_tag), and such an alias is not taken.
		text = target[scope+at+1:]
		if len(text) > 0 && text[0] == '.' || bytes.Contains(target[:scope+at], []byte("://")) {
			return false
		}
		return !bytes.ContainsAny(text, ":/")
	}
	return !bytes.ContainsAny(text, ":/") || bunSourceParses(text)
}

// bunSourceParses reports whether Bun parses a dependency version with a `:` or a `/` for certain,
// as Tag::infer and parse_with_tag in dependency.rs at bun-v1.4.5 read it, in the forms a
// package.json gives a source:
//
//   - a path with no `:` that starts with `.`, `/` or `~`, which Bun infers as a folder or a
//     tarball, or `~1.2.3`, a range, and reads whole;
//   - `git+ssh:`, `git+file:`, `git+git:` or `ssh:` and anything after it, a git URL Bun reads whole;
//   - `http://`, `https://`, `git://`, `git+http://` or `git+https://` and anything after it, which
//     Bun reads as a remote tarball or a git URL, apart from a path after `github.com/` that
//     is_github_shorthand takes, a GitHub source, which is read only as bunGitHubPath takes it;
//   - `github:` and a path bunGitHubPath takes, and such a path alone;
//   - `user@host:path` with no `://`, which Bun infers as a git URL (is_scp_like_path).
//
// A GitHub source is read only where HostedGitInfo::from_url in hosted_git_info.rs takes it apart
// and Bun finds its owner and repository in the text, which bunGitHubPath makes certain.
func bunSourceParses(text []byte) bool {
	if bytes.IndexByte(text, ':') < 0 && (text[0] == '.' || text[0] == '/' || text[0] == '~') {
		return true
	}
	for _, prefix := range []string{"git+ssh:", "git+file:", "git+git:", "ssh:"} {
		if bytes.HasPrefix(text, []byte(prefix)) {
			return true
		}
	}
	for _, scheme := range []string{"http://", "https://", "git://", "git+http://", "git+https://"} {
		rest, found := bytes.CutPrefix(text, []byte(scheme))
		if !found {
			continue
		}
		path, github := bytes.CutPrefix(rest, []byte("github.com/"))
		if !github || strings.HasPrefix(scheme, "http") && bunGitHubTarballPath(path) ||
			!bunGitHubShorthand(path) {
			return true
		}
		return bunGitHubPath(path)
	}
	if path, found := bytes.CutPrefix(text, []byte("github:")); found {
		return bunGitHubShorthand(path) && bunGitHubPath(path)
	}
	if bunGitHubShorthand(text) {
		return bunGitHubPath(text)
	}
	return bunScpGitURL(text)
}

// bunGitHubShorthand reports whether is_github_shorthand in hosted_git_info.rs at bun-v1.4.5 takes
// a text: it does not start with `.` or `/`, has a `/`, has no `:`, `@`, white space or second `/`
// before its last `#`, and has no `/` right before that `#`, or at its end when it has none.
func bunGitHubShorthand(text []byte) bool {
	if len(text) == 0 || text[0] == '.' || text[0] == '/' {
		return false
	}
	pound, slash := -1, false
	for index, char := range text {
		switch char {
		case ':', '@':
			if pound < 0 {
				return false
			}
		case '#':
			pound = index
		case '/':
			if slash && pound < 0 {
				return false
			}
			slash = true
		case ' ', '\t', '\n', '\r', '\v', '\f':
			if pound < 0 {
				return false
			}
		}
	}
	end := len(text)
	if pound >= 0 {
		end = pound
	}
	return slash && (end == 0 || text[end-1] != '/')
}

// bunGitHubTarballPath reports whether is_github_tarball_path in dependency.rs at bun-v1.4.5 takes
// the path after `github.com/`: one bunVersionless reads as a tarball by its ending, or one whose
// third segment is `tarball`.
func bunGitHubTarballPath(path []byte) bool {
	lower := bytes.ToLower(path)
	if bytes.HasSuffix(lower, []byte(".tgz")) || bytes.HasSuffix(lower, []byte(".tar.gz")) ||
		bytes.HasSuffix(lower, []byte(".tar")) {
		return true
	}
	segments := bytes.SplitN(path, []byte("/"), 4)
	return len(segments) >= 3 && string(segments[2]) == "tarball"
}

// bunGitHubPathRe is a GitHub owner and repository with an optional committish, in the characters
// for which hosted_git_info.rs takes the path apart with nothing to decode or to normalize: an
// owner of letters, digits and `-`, a repository that starts with a letter, a digit or `_`, so it is
// never `.`, `..` or `.git`, and a committish of printable ASCII other than `%`.
var bunGitHubPathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9._-]*(#[!-$&-~]*)?$`)

// bunGitHubPath reports whether Bun parses a GitHub owner and repository, the text after
// `github:` or `github.com/` or a shorthand, for certain: HostedGitInfo::from_url takes it apart
// and finds both parts non-empty, and parse_with_tag finds each in the text (dependency.rs at
// bun-v1.4.5), which holds when bunGitHubPathRe matches it.
func bunGitHubPath(path []byte) bool {
	return bunGitHubPathRe.Match(path)
}

// bunScpGitURLRe is `user@host:path`, a user that starts with a letter, a host of letters, digits,
// `.` and `-`, and a path, as in `git@github.com:owner/repo.git`.
var bunScpGitURLRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*@[A-Za-z0-9.-]+:`)

// bunScpGitURL reports whether Bun infers a text as a git URL for certain: `user@host:path` with no
// `://`, which no branch of Tag::infer takes before is_scp_like_path, and which Bun reads as a git
// URL whatever HostedGitInfo::from_url finds, as no such URL has a shortcut's representation.
func bunScpGitURL(text []byte) bool {
	return bunScpGitURLRe.Match(text) && !bytes.Contains(text, []byte("://"))
}

// bunParsedVersionPrefixes are the prefixes after which Bun parses any text as a dependency
// version: a catalog reference, a workspace, a symlink and a local file or folder.
var bunParsedVersionPrefixes = []string{"catalog:", "workspace:", "link:", "file:"}

// bunSelectorKey reports whether Bun's parse_package_segment (override_selector.rs at
// bun-v1.4.5) reads an override key for certain: a name in the npm name grammar, alone or with
// `@` and a range bunSelectorRange takes.
func bunSelectorKey(key string) bool {
	name, versionRange, ranged := splitDescriptor(key)
	if !ranged {
		return nameRe.MatchString(key)
	}
	return nameRe.MatchString(name) && bunSelectorRange(versionRange)
}

// bunPlainVersionRe is one to three numbers with dots between them, which Bun reads as a version or
// a range, `1` in the `brace-expansion@1` Bun writes for an override of that major version, rather
// than a dist-tag (is_dist_tag_with_leading_digit in dependency.rs and Version::parse in
// semver/Version.rs at bun-v1.4.5).
var bunPlainVersionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)

// bunSelectorRange reports whether Bun infers an override range as a registry range, the only
// kind it takes there (is_selector_range and lockfile_range in OverrideMap.rs, and Tag::infer in
// dependency.rs at bun-v1.4.5): one starting with `^`, `=`, `<`, `>`, `*` or `|`, or with `~`
// not before a `/`, or a plain version of at most 17 bytes. An empty range is refused.
func bunSelectorRange(versionRange string) bool {
	switch {
	case versionRange == "":
		return false
	case strings.IndexByte("^=<>*|", versionRange[0]) >= 0:
		return true
	case versionRange[0] == '~':
		return !strings.HasPrefix(versionRange, "~/")
	}
	return len(versionRange) <= 17 && bunPlainVersionRe.MatchString(versionRange)
}

// bunWorkspace is the members of a bun.lock workspace object that Bun's reader reads, each the
// first member of its name: Expr::get and ObjectJSON::get return the first member whose decoded
// key equals the name byte for byte (ast/expr.rs and ast/e.rs at bun-v1.4.5), so a later
// repeat, or a key in another case such as `Name`, is not read. groups holds the first member of
// each group in bunDependencyGroups, by its place there.
type bunWorkspace struct {
	name, version, unresolved, optionalPeers []byte
	groups                                   [len(bunDependencyGroups)][]byte
}

// bunDependencyGroups are the dependency groups Bun's reader reads from a workspace, in its order
// (WORKSPACE_DEPENDENCY_GROUPS in bun.lock.rs at bun-v1.4.5).
var bunDependencyGroups = [...]string{"dependencies", "devDependencies", "optionalDependencies",
	"peerDependencies"}

// readBunWorkspace finds the members of a workspace object Bun's reader reads, in one pass that
// keeps each as a slice of the object.
func readBunWorkspace(workspace []byte) bunWorkspace {
	var fields bunWorkspace
	keep := func(slot *[]byte, value []byte) {
		if *slot == nil {
			*slot = value
		}
	}
	jsonMembers(workspace, func(key string, value []byte) bool {
		switch key {
		case "name":
			keep(&fields.name, value)
		case "version":
			keep(&fields.version, value)
		case "unresolved":
			keep(&fields.unresolved, value)
		case "optionalPeers":
			keep(&fields.optionalPeers, value)
		default:
			for index, group := range bunDependencyGroups {
				if key == group {
					keep(&fields.groups[index], value)
				}
			}
		}
		return true
	})
	return fields
}

// identity returns a workspace's name, and reports whether Bun's reader reads the workspace and
// whether it reads it in a form modeled here. The root, under the empty key, may have no name, and
// any other workspace needs one, and a name that is there must be a string, null refused. A
// member's version that is there must be a string Bun reads as a semantic version ("Expected a
// string name property", "Expected a string version property" and "Invalid semver version" in
// bun.lock.rs at bun-v1.4.5). A version Bun's own parser decides on, any but one versionRe matches
// with each number fitting 64 bits, is not modeled.
func (fields bunWorkspace) identity(workspaceKey string) (name string, read, modeled bool) {
	switch {
	case fields.name == nil && workspaceKey == "":
	case fields.name == nil || fields.name[0] != '"' || json.Unmarshal(fields.name, &name) != nil:
		return "", false, false
	}
	if workspaceKey == "" || fields.version == nil {
		return name, true, true
	}
	var version string
	if fields.version[0] != '"' || json.Unmarshal(fields.version, &version) != nil {
		return "", false, false
	}
	return name, true, bunWorkspaceVersion(version)
}

// bunWorkspaceVersion reports whether a workspace version is one Bun reads as a semantic version
// for certain: one versionRe matches, with each of the three numbers fitting the unsigned 64-bit
// integers Bun reads them as (VersionType<u64> in src/semver/Version.rs at bun-v1.4.5).
func bunWorkspaceVersion(version string) bool {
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

// bunDeclarations records, by `packages` key, the dependencies one workspace, named name, declares,
// each dependency read counted as a declared name, apart from an optional dependency the workspace
// lists as unresolved. A member's dependency matches the key prefix and its name when `packages`
// has one. It reads the members fields holds, the first of each name, and reports ok false when a
// dependency map, a dependency's range, its unresolved list or its optionalPeers list has another
// type, and modeled false when a dependency's name is outside the npm name grammar or longer than
// a package name, its range is one whose parse bunVersionParses does not decide, or a required
// peer's range is one whose binding bunPeersBound does not check. It appends each other required
// peer to peers, and to unbound each production or development dependency of the root or of a
// linked member that no `packages` key binds.
func bunDeclarations(workspaceKey, name, prefix string, fields bunWorkspace, packages map[string][]byte,
	declared map[string]string, rootDeclared map[string]bool, peers *[]bunPeer, unbound, required *[]string,
	plainPeer func(string, []byte) bool, budget *recordBudget) (ok, modeled bool) {
	ok, modeled = true, true
	// Bun 1.4.4 and later list under `unresolved` the optional dependencies an install did not
	// resolve although the tree has another package of that name, so that its reader does not
	// resolve them to that package, and its reader refuses a value that is not an array of strings
	// (bun.lock.rs at bun-v1.4.5). Such a declaration makes no package direct.
	unresolved := map[string]bool{}
	if names := fields.unresolved; names != nil {
		isArray := jsonElements(names, func(element []byte) bool {
			var unresolvedName string
			if element[0] != '"' || json.Unmarshal(element, &unresolvedName) != nil {
				ok = false
				return false
			}
			if !budget.name() {
				return false
			}
			unresolved[unresolvedName] = true
			return true
		})
		if !isArray || !ok {
			return false, modeled
		}
	}
	// The reader refuses an optionalPeers value that is not an array of strings the same way, null
	// included, so every element is checked, and each name is kept as a declared name while the
	// budget lasts. A peer it names is optional, which Bun binds by the tree.
	optionalPeers := map[string]bool{}
	if names := fields.optionalPeers; names != nil {
		isArray := jsonElements(names, func(element []byte) bool {
			if ok = element[0] == '"'; ok && budget.name() {
				var peerName string
				ok = json.Unmarshal(element, &peerName) == nil
				optionalPeers[peerName] = true
			}
			return ok
		})
		if !isArray || !ok {
			return false, modeled
		}
	}
	for index, group := range bunDependencyGroups {
		names := fields.groups[index]
		if names == nil {
			continue
		}
		depType := npmDeclarationGroups[group]
		// Bun's reader refuses a dependency group that is not an object, null included
		// (parse_append_dependencies in bun.lock.rs at bun-v1.4.5).
		if names[0] != '{' {
			return false, modeled
		}
		jsonMembers(names, func(dependency string, value []byte) bool {
			// Bun's reader refuses a range that is not a string (parse_append_dependencies in
			// bun.lock.rs at bun-v1.4.5).
			if value[0] != '"' {
				ok = false
				return false
			}
			// It then parses the range and refuses the file for one dependency::parse does not
			// take (parse_append_dependencies in bun.lock.rs at bun-v1.4.5), an unresolved
			// optional's included, so a range whose parse bunVersionParses does not decide leaves
			// the file not modeled.
			if !bunVersionParses(value) {
				modeled = false
			}
			// Every dependency read is a declared name, and a name longer than a package name
			// can be is not combined with the workspace's, so a long name repeated over many
			// dependencies costs no memory.
			if !budget.name() {
				return false
			}
			if depType == dependencyTypeOptional && unresolved[dependency] {
				return true
			}
			// Bun's reader binds a dependency of the root to the top-level key of its name, and
			// one of a linked member under the member's prefix and then at the top level, each
			// key a member's name included, and leaves an optional dependency or a peer unbound
			// where none is, while a member that is not linked has its dependencies bound later
			// (bun.lock.rs at bun-v1.4.5). A member's name or a dependency's longer than a package
			// name leaves the file not modeled, and the two are not joined.
			if (depType == dependencyTypeProd || depType == dependencyTypeDev) && packages[dependency] == nil &&
				(workspaceKey == "" || len(name) <= maxNameLen && len(dependency) <= maxNameLen &&
					!strings.HasPrefix(prefix, "./") && packages[prefix+dependency] == nil) {
				*unbound = append(*unbound, dependency)
			}
			if (depType == dependencyTypeProd || depType == dependencyTypeDev) && workspaceKey != "" &&
				strings.HasPrefix(prefix, "./") {
				*required = append(*required, dependency)
			}
			// Bun's reader binds a declaration to the `packages` key of its text, under the
			// member's prefix or at the top level, whatever the name (bun.lock.rs at bun-v1.4.5),
			// so an alias longer than a package name, or one such as `a/b` that names a nested
			// key, is bound where the table does not look, and the file is not modeled.
			if len(dependency) > maxNameLen || !nameRe.MatchString(dependency) {
				modeled = false
				return true
			}
			if workspaceKey != "" && len(name) > maxNameLen {
				return true
			}
			key := dependency
			// A member named "" looks its copies up under `/` or `.//`, as Bun's reader joins the
			// prefix, the empty name, a slash and the dependency (bun.lock.rs at bun-v1.4.5).
			// From `./<name>`, the key of a member whose name a root dependency took, Bun's
			// reader binds a dependency under `./<name>/`, then `./`, then at the top level
			// (bunWorkspaceAlias), and a key under `./` it binds there is not modeled. The root's
			// declarations match the top-level keys, so its name, which has no length limit, is
			// never joined with a dependency.
			if workspaceKey != "" {
				if nested := prefix + dependency; packages[nested] != nil {
					key = nested
				} else if strings.HasPrefix(prefix, "./") && packages["./"+dependency] != nil {
					modeled = false
				}
			}
			if depType == dependencyTypePeer && !optionalPeers[dependency] {
				// Bun binds a peer whose range starts with `workspace:` by the tree. A range
				// plainPeer does not take can be an alias or a git source, which bunPeersBound does
				// not check, so the file is not modeled.
				rangeText := value[1 : len(value)-1]
				switch {
				case bytes.HasPrefix(rangeText, []byte("workspace:")):
				case !plainPeer(dependency, rangeText):
					modeled = false
				default:
					*peers = append(*peers, bunPeer{name: dependency, key: key})
				}
			}
			declared[key] = declaredDependencyType(declared[key], depType)
			rootDeclared[key] = rootDeclared[key] || workspaceKey == ""
			return true
		})
		// The package record cap does not stop the declarations, only the name budget does.
		if !ok || budget.namesSpent {
			break
		}
	}
	return ok, modeled
}

// bunWorkspaceLink reports whether Bun's reader finds the member workspace named name, at path,
// under the top-level `packages` key of its name, linked, and whether the entry there is in a form
// modeled here. Bun's reader puts each member under its name before it reads `packages`, and a
// `packages` entry there that is not a workspace replaces it, while a workspace entry leaves it
// (pkg_map in bun.lock.rs at bun-v1.4.5). So the member is linked when `packages` has no such key
// and when the entry is `["<name>@workspace:<path>"]`, and not linked when the entry is a root
// dependency's package of that name. Bun's writer writes no other entry there: a `workspace:` entry
// for another name or path, which Bun reads as linked, a `file:` entry, which Bun refuses
// ("Duplicate package path"), and an identifier that does not decode are not modeled. Each entry's
// identifier is decoded once and kept in identifiers, so the work is bounded by the file's size
// however many workspaces have one name.
func bunWorkspaceLink(packages map[string][]byte, identifiers map[string]string,
	name, path string) (linked, modeled bool) {
	raw := packages[name]
	if raw == nil {
		return true, true
	}
	identifier, decoded := identifiers[name]
	if !decoded {
		jsonElements(raw, func(element []byte) bool {
			if element[0] == '"' {
				_ = json.Unmarshal(element, &identifier)
			}
			return false
		})
		identifiers[name] = identifier
	}
	entryName, spec, ok := splitDescriptor(identifier)
	switch {
	case !ok:
		return false, false
	case entryName == name && spec == "workspace:"+path:
		return true, true
	case strings.HasPrefix(spec, "workspace:"), strings.HasPrefix(spec, "file:"):
		return false, false
	}
	return false, true
}

// bunMember is a member workspace's name and whether Bun's reader finds it linked, under the
// top-level `packages` key of its name, as bunWorkspaceLink decides.
type bunMember struct {
	name   string
	linked bool
	// required are the names of the dependencies and devDependencies of a member that is not
	// linked, which Bun's reader binds from its `./<name>` entry.
	required []string
}

// bunAlias is how Bun's reader reads a `workspace:` entry in `packages`.
type bunAlias int

const (
	// bunAliasRead is an entry the table reads as Bun does: a linked member's own entry under its
	// name, the entry under `./<name>` that Bun's writer writes for a member that is not linked,
	// or another key's entry for a linked member.
	bunAliasRead bunAlias = iota
	// bunAliasUnmodeled is another key's entry for a member that is not linked, or for a path the
	// table cannot match.
	bunAliasUnmodeled
	// bunAliasRefused is another key's entry for a path no member has.
	bunAliasRefused
)

// bunWorkspaceAlias reads a `workspace:<path>` entry at a `packages` key. Bun's reader puts each
// member under its name before it reads `packages`, and maps any other key with a `workspace:`
// entry to the member whose `workspaces` key is the path, byte for byte, refusing an entry whose
// path no member has ("Unknown workspace" in bun.lock.rs at bun-v1.4.5). It binds a linked
// member's declarations once, from the workspace, and skips such an entry when it binds each
// `packages` row, but binds the declarations of a member that is not linked again from every
// key mapped to it, under that key and then at each key above it, which can replace the binding
// from `./<name>/` (the loop over pkg_rows and find_resolution in bun.lock.rs). From the key
// `./<name>`, where Bun 1.4.4 and later write such a member's entry, it looks a dependency up
// under `./<name>/`, then `./`, then at the top level, which bunDeclarations reads, so only an
// entry for such a member under another key is not modeled. A key that is a member's name has
// its entry checked by bunWorkspaceLink, which leaves the file not modeled for anything but the
// member's own entry.
func bunWorkspaceAlias(key, path string, members map[string]bunMember, membersPartial bool) bunAlias {
	member, known := members[path]
	switch {
	case known && (member.name == key || member.linked || key == "./"+member.name):
		return bunAliasRead
	case known || membersPartial:
		return bunAliasUnmodeled
	}
	return bunAliasRefused
}

// bunEntry is a candidate and whether the entry is skipped: a workspace member, the project's own
// `root:` entry, or a package with no semantic version.
type bunEntry struct {
	candidate
	skip bool
	// unmodeled marks a registry entry from lockfileVersion 2 whose integrity Bun's reader may
	// refuse, which its writer never writes.
	unmodeled bool
	// info is the metadata object of an entry whose dependencies Bun's reader binds from its key,
	// every entry but the root's and a workspace's, as a slice of the file.
	info []byte
}

// maxBunElements is the most elements Bun's writer gives a `packages` array: an npm package has
// its identifier, registry, metadata object and integrity, and a git package its identifier,
// metadata object, commit and integrity. Every other kind has fewer.
const maxBunElements = 4

// bunCandidate reads the `packages` array at key. It reports false for a value that is not an
// array with an identifier string in its first place, an array with more elements than Bun
// writes, a registry entry with fewer than four elements or with an element of a type Bun's
// writer does not give it there, or metadata whose dependency members bunInfoDependencies does
// not take: Bun writes `[identifier, registry, metadata, integrity]` with a string registry, empty
// for the default one, a metadata object and a string integrity, and its reader refuses a missing
// element or any other type (bun.lock.rs at bun-v1.4.5).
func bunCandidate(key string, raw []byte, lockfileVersion int) (bunEntry, bool) {
	// The elements read are kept by their place, as slices of raw rather than copies, and the
	// scan stops at the first element past maxBunElements.
	var identifierRaw, registryRaw, metadata, integrityRaw []byte
	count := 0
	isArray := jsonElements(raw, func(element []byte) bool {
		switch count {
		case 0:
			identifierRaw = element
		case 1:
			registryRaw = element
		case 2:
			metadata = element
		case 3:
			integrityRaw = element
		}
		count++
		return count <= maxBunElements
	})
	if !isArray || count == 0 || count > maxBunElements {
		return bunEntry{}, false
	}
	var identifier string
	if json.Unmarshal(identifierRaw, &identifier) != nil {
		return bunEntry{}, false
	}
	// Bun's writer writes the root of a project with no name as `@root:`, and its reader reads any
	// identifier starting with `@root:` as the root, with an empty name (bun.lock.rs at bun-v1.4.5).
	name, spec, ok := "", strings.TrimPrefix(identifier, "@"), true
	if !strings.HasPrefix(identifier, "@root:") {
		name, spec, ok = splitDescriptor(identifier)
	}
	// Bun's writer writes an alias's package under its real name, and its reader parses an `npm:`
	// identifier as a registry version, which it refuses (Resolution::from_text_lockfile in
	// resolution.rs at bun-v1.4.5), so such an entry is counted.
	// Bun's reader also refuses a name it does not take as a folder under node_modules
	// (is_safe_install_folder_name in dependency.rs at bun-v1.4.5), whatever the entry's kind.
	if !ok || strings.HasPrefix(spec, "npm:") || name != "" && !bunSafeFolderName(name) {
		return bunEntry{}, false
	}
	entry := bunEntry{candidate: candidate{name: name, version: spec}}
	if bunVersionless(spec) && (!versionRe.MatchString(spec) || bunTarballEnding(spec)) {
		source := bunSourceKind(spec)
		// Bun's reader refuses such an entry without an object in the second place, apart from a
		// workspace member's, and a git or GitHub entry without a tag it takes in the third place
		// (bun.lock.rs at bun-v1.4.5), so one is counted, as is a source Bun may read as another
		// kind than the one the table takes it for.
		if source == bunSourceUnknown ||
			source != bunSourceWorkspace && (count < 2 || registryRaw[0] != '{') {
			return bunEntry{}, false
		}
		if source == bunSourceGit && (count < 3 || !bunTagSafe(metadata)) {
			return bunEntry{}, false
		}
		// From lockfileVersion 2 Bun's reader refuses the file for an integrity that is there, a
		// string that is not empty, and that it cannot parse, after a tarball's dependencies or a
		// git entry's tag (parse_integrity in bun.lock.rs), and the table takes only one
		// validIntegrity or bunCanonicalDigest takes.
		integrity := []byte(nil)
		switch source {
		case bunSourceTarball:
			integrity = metadata
		case bunSourceGit:
			integrity = integrityRaw
		}
		if lockfileVersion >= 2 && len(integrity) > 0 && integrity[0] == '"' {
			var text string
			if json.Unmarshal(integrity, &text) != nil {
				return bunEntry{}, false
			}
			if _, padded := bunCanonicalDigest(text); text != "" && !validIntegrity(text) && !padded {
				return bunEntry{}, false
			}
		}
		// Bun's reader reads the dependencies of every such entry but the root and a workspace
		// member from its metadata, the second element.
		if !strings.HasPrefix(spec, "workspace:") && !strings.HasPrefix(spec, "root:") {
			if !bunInfoDependencies(key, registryRaw) {
				return bunEntry{}, false
			}
			entry.info = registryRaw
		}
		entry.skip = true
		return entry, true
	}
	entry.kind = kindRemote
	if count < maxBunElements {
		return bunEntry{}, false
	}
	// Each element is read by its place, and starts at its first byte, which says its type. Any
	// string in the integrity's place goes to the collector's check, so a value that fails it is
	// counted.
	if metadata[0] != '{' || !bunInfoDependencies(key, metadata) {
		return bunEntry{}, false
	}
	entry.info = metadata
	if registryRaw[0] != '"' || json.Unmarshal(registryRaw, &entry.resolved) != nil {
		return bunEntry{}, false
	}
	if integrityRaw[0] != '"' || json.Unmarshal(integrityRaw, &entry.integrity) != nil {
		return bunEntry{}, false
	}
	// From lockfileVersion 2 Bun's reader refuses an integrity that is not empty and that it does
	// not support, and an empty or unsupported one beside a URL outside the default registry and
	// the one configured for the package's scope ("Missing integrity hash for npm package resolved
	// to a tarball URL outside the configured registry" in bun.lock.rs at bun-v1.4.5). Bun's writer
	// writes a URL under the default registry as "", and writes version 1 for a file with any other
	// URL and no supported integrity (Stringifier::version_to_write). The scope's registry is not
	// in the file, so such an entry is not modeled.
	// Bun's writer writes a SHA-256 or SHA-384 digest with more padding than base64 gives it, which
	// its reader takes (bunCanonicalDigest). The column holds one spelling of each digest, so such a
	// record is reported in its canonical encoding, with the same digest.
	canonical, padded := bunCanonicalDigest(entry.integrity)
	if lockfileVersion >= 2 && (entry.integrity != "" && !validIntegrity(entry.integrity) && !padded ||
		entry.integrity == "" && entry.resolved != "") {
		entry.unmodeled = true
	}
	if padded {
		entry.integrity = canonical
	}
	entry.installScript = bunInstallScript(metadata)
	return entry, true
}

// bunCanonicalDigest returns the canonical encoding of an integrity record that is a SHA-256 or
// SHA-384 digest as Bun's writer writes it, and reports whether it is one: the digest in base64
// without padding and then `==`, which Bun appends to every digest but a SHA-1 one (Display for
// Integrity in integrity.rs at bun-v1.4.5, and integrity.zig before). A SHA-256 digest then has
// one `=` more than its padded encoding and a SHA-384 digest two, while a SHA-1 and a SHA-512
// digest match theirs, which validIntegrity takes. Bun's reader removes every trailing `=` before
// it decodes a digest (Integrity::parse_entry), and writes lockfileVersion 2 or 3 for a file with
// such a digest, as for any supported one.
func bunCanonicalDigest(integrity string) (string, bool) {
	algorithm, payload, found := strings.Cut(integrity, "-")
	if len(integrity) > maxIntegrityLen || !found || algorithm != "sha256" && algorithm != "sha384" {
		return "", false
	}
	digest, padded := strings.CutSuffix(payload, "==")
	decoded, err := bunUnpadded.DecodeString(digest)
	if !padded || err != nil || len(decoded) != integrityDigestSizes[algorithm] ||
		bunUnpadded.EncodeToString(decoded) != digest {
		return "", false
	}
	return algorithm + "-" + base64.StdEncoding.EncodeToString(decoded), true
}

// bunUnpadded is base64 without padding, with nonzero padding bits refused, so a digest has one
// spelling.
var bunUnpadded = base64.RawStdEncoding.Strict()

// bunInfoDependencies reports whether Bun's reader takes the dependency members of the metadata
// object of the `packages` entry at key, the first member of each name (parse_append_dependencies
// in bun.lock.rs at bun-v1.4.5): an optionalPeers or unresolved that is an array of strings, and
// each dependency group an object whose ranges are strings bunVersionParses takes and whose names
// fit the path buffer Bun joins them to the key in, a slash between. That buffer is 1,024 bytes on
// macOS and larger on Linux and Windows (MAX_PATH_BYTES in bun_core/util.rs), so a longer pair is
// not taken. The scan reads each key and range in place, and decodes only a key with an escape.
func bunInfoDependencies(key string, info []byte) bool {
	const optionalPeersSlot, unresolvedSlot = len(bunDependencyGroups), len(bunDependencyGroups) + 1
	var seen [len(bunDependencyGroups) + 2]bool
	taken := true
	jsonRawMembers(info, func(rawKey, value []byte) bool {
		name := rawKey[1 : len(rawKey)-1]
		if bytes.IndexByte(rawKey, '\\') >= 0 {
			decoded, read := jsonKey(rawKey)
			if !read {
				taken = false
				return false
			}
			name = []byte(decoded)
		}
		slot := -1
		switch string(name) {
		case "optionalPeers":
			slot = optionalPeersSlot
		case "unresolved":
			slot = unresolvedSlot
		default:
			for index, group := range bunDependencyGroups {
				if string(name) == group {
					slot = index
				}
			}
		}
		if slot < 0 || seen[slot] {
			return true
		}
		seen[slot] = true
		if slot >= len(bunDependencyGroups) {
			// Every element of the array is a string.
			isArray := jsonElements(value, func(element []byte) bool {
				taken = element[0] == '"'
				return taken
			})
			taken = taken && isArray
			return taken
		}
		if value[0] != '{' {
			taken = false
			return false
		}
		jsonRawMembers(value, func(rawName, version []byte) bool {
			nameLen := len(rawName) - 2
			if bytes.IndexByte(rawName, '\\') >= 0 {
				decoded, _ := jsonKey(rawName)
				nameLen = len(decoded)
			}
			taken = version[0] == '"' && bunVersionParses(version) && len(key)+1+nameLen <= bunPathBufferMin
			return taken
		})
		return taken
	})
	return taken
}

// bunPathBufferMin is the smallest path buffer Bun 1.4.5 builds for, macOS's PATH_MAX.
const bunPathBufferMin = 1024

// bunTagSafe reports whether a git or GitHub entry's third element is a tag Bun's reader takes at
// every lockfileVersion: a string of 1 to 256 bytes of ASCII letters, digits, `-`, `_` and `.`,
// not starting with `-` and other than `.` and `..` (is_safe_resolved_tag in repository.rs at
// bun-v1.4.5). Bun writes a commit or `<owner>-<repo>-<commit>` there. Its reader checks a git
// tag's characters only from lockfileVersion 2, so a git tag it takes at an earlier version only
// is counted too.
func bunTagSafe(raw []byte) bool {
	var tag string
	if raw[0] != '"' || json.Unmarshal(raw, &tag) != nil {
		return false
	}
	return bunTagRe.MatchString(tag) && tag != "." && tag != ".."
}

// bunTagRe matches 1 to 256 bytes of ASCII letters, digits, `-`, `_` and `.`, the first not `-`.
var bunTagRe = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,255}$`)

// bunVersionless reports whether an identifier's part after the name is one of the forms Bun's
// lockfile writer gives a package with no registry version (bun.lock.rs at bun-v1.4.5): `root:`,
// `workspace:`, `file:` and `link:` with a path, `git+` and `github:` with a repository, an http or
// https tarball URL, and a local tarball path ending in .tgz, .tar.gz or .tar, in any case, as
// Bun's is_tarball reads it (dependency.rs at bun-v1.4.5). Bun reads any other part as a registry version, so one that is not a
// semantic version, such as `1.0.x` or `unknown:1.0.0`, goes to the collector and is counted.
func bunVersionless(spec string) bool {
	for _, prefix := range bunVersionlessPrefixes {
		if strings.HasPrefix(spec, prefix) {
			return true
		}
	}
	lower := strings.ToLower(spec)
	return strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tar")
}

// bunVersionlessPrefixes are the prefixes bunVersionless takes for a source.
var bunVersionlessPrefixes = []string{"root:", "workspace:", "file:", "link:", "git+", "github:",
	"http://", "https://"}

// bunTarballEnding reports whether a text ends as Bun's is_tarball reads a tarball's name, in .tgz,
// .tar.gz or .tar in any case (dependency.rs at bun-v1.4.5).
func bunTarballEnding(text string) bool {
	lower := strings.ToLower(text)
	return strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tar")
}

// bunSource is the kind of entry Bun's reader makes of an identifier bunVersionless takes.
type bunSource int

const (
	// bunSourceUnknown is a source Bun may read as another kind, or refuse.
	bunSourceUnknown bunSource = iota
	// bunSourceWorkspace is a member, `workspace:`.
	bunSourceWorkspace
	// bunSourcePath is the root, `root:`, or a folder or symlink, `file:` or `link:`, which carry no
	// integrity.
	bunSourcePath
	// bunSourceGit is a git or GitHub source, which has a tag and then an optional integrity.
	bunSourceGit
	// bunSourceTarball is a local or remote tarball, which has an optional integrity after its
	// dependencies.
	bunSourceTarball
)

// bunSourceKind returns the kind of entry Bun's reader makes of the part of an identifier after the
// name, as Resolution::from_text_lockfile in resolution.rs and Tag::infer in dependency.rs at
// bun-v1.4.5 read it, in the forms its writer gives a source: `root:`, `workspace:`, `file:` and
// `link:`, which it reads by their prefix; `git+` before `ssh:`, `file:`, `git:`, `http://` or
// `https://`, a git URL, and `github:` before a shorthand bunGitHubShorthand takes, a GitHub source;
// an `http://` or `https://` URL whose host is not one HostedGitInfo::from_url names, or that is a
// GitHub tarball path, or a path on such a host bunHostedTarball takes, which it reads as a
// tarball; and a path ending as a tarball that Tag::infer does not first read as a range, as one
// starting with `=`, `>`, `<`, `^`, `*`, `|`, `~` before anything but `/`, or `x.` is, with no `:`
// or only the one after a drive letter before `/` or a backslash. Any other source is unknown: a `git+` or `github:` that
// Bun reads as a dist-tag and refuses, or as a tarball, and a URL on a git host, which Bun can read
// as a git source that needs a tag.
func bunSourceKind(spec string) bunSource {
	for _, prefix := range []string{"root:", "file:", "link:"} {
		if strings.HasPrefix(spec, prefix) {
			return bunSourcePath
		}
	}
	if strings.HasPrefix(spec, "workspace:") {
		return bunSourceWorkspace
	}
	if rest, found := strings.CutPrefix(spec, "git+"); found {
		for _, scheme := range []string{"ssh:", "file:", "git:", "http://", "https://"} {
			if strings.HasPrefix(rest, scheme) {
				return bunSourceGit
			}
		}
		return bunSourceUnknown
	}
	if rest, found := strings.CutPrefix(spec, "github:"); found {
		if bunGitHubShorthand([]byte(rest)) {
			return bunSourceGit
		}
		return bunSourceUnknown
	}
	for _, scheme := range []string{"http://", "https://"} {
		if rest, found := strings.CutPrefix(spec, scheme); found {
			if path, github := strings.CutPrefix(rest, "github.com/"); github && bunGitHubTarballPath([]byte(path)) {
				return bunSourceTarball
			}
			host, path, plain := bunURLParts(rest)
			host = strings.TrimPrefix(host, "www.")
			if plain && (!bunGitHosts[host] || bunHostedTarball(host, path)) {
				return bunSourceTarball
			}
			return bunSourceUnknown
		}
	}
	if !bunTarballEnding(spec) {
		return bunSourceUnknown
	}
	if len(spec) > 2 && (spec[0]|0x20 >= 'a' && spec[0]|0x20 <= 'z') && spec[1] == ':' &&
		(spec[2] == '/' || spec[2] == '\\') && strings.IndexByte(spec[2:], ':') < 0 {
		return bunSourceTarball
	}
	if strings.IndexByte(spec, ':') < 0 && strings.IndexByte("=><^*|", spec[0]) < 0 &&
		(spec[0] != '~' || len(spec) > 1 && spec[1] == '/') &&
		(len(spec) < 2 || spec[1] != '.' || spec[0]|0x20 != 'x') {
		return bunSourceTarball
	}
	return bunSourceUnknown
}

// bunGitHosts are the hosts HostedGitInfo::from_url in hosted_git_info.rs at bun-v1.4.5 names, after
// a leading `www.`.
var bunGitHosts = map[string]bool{"bitbucket.org": true, "gist.github.com": true, "github.com": true,
	"gitlab.com": true, "git.sr.ht": true}

// bunURLParts returns the host of a URL's text after `://`, in lower case, and its path, and
// reports whether the host is plain: an authority up to the first `/`, backslash, `?` or `#`, as a
// URL parser reads one for http and https, with any user information up to its last `@` and a port
// of digits left out, and a host of ASCII letters, digits, `.` and `-` only. A host with anything
// else, such as a percent escape, a tab, which a URL parser removes, or brackets, is not plain, and
// neither is an empty one, after which a URL parser reads the next segment as the host. The path is
// the text after the authority up to the first `?` or `#`.
func bunURLParts(rest string) (host, path string, plain bool) {
	authority := rest
	if end := strings.IndexAny(rest, "/\\?#"); end >= 0 {
		authority, path = rest[:end], rest[end:]
		if query := strings.IndexAny(path, "?#"); query >= 0 {
			path = path[:query]
		}
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		for _, char := range authority[colon+1:] {
			if char < '0' || char > '9' {
				return "", "", false
			}
		}
		authority = authority[:colon]
	}
	if authority == "" {
		return "", "", false
	}
	for _, char := range authority {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '.',
			char == '-':
		default:
			return "", "", false
		}
	}
	return strings.ToLower(authority), path, true
}

// bunHostedPathRe is a URL path a URL parser keeps as written: `/` and segments of ASCII letters,
// digits and `-._~!$&'()*+,;=:@`, with no percent escape, backslash or white space.
var bunHostedPathRe = regexp.MustCompile(`^(/[A-Za-z0-9\-._~!$&'()*+,;=:@]+)+$`)

// bunHostedTarball reports whether HostedGitInfo::from_url in hosted_git_info.rs at bun-v1.4.5
// finds no repository in a URL on a host it names, host without `www.`, so Tag::infer reads the URL
// as a tarball: a github.com path whose third segment is there and is not `tree`, a gitlab.com path
// with `/-/` or `/archive.tar.gz` after its leading `/`, a bitbucket.org path whose third segment is `get`, a
// gist.github.com path whose third segment is `raw`, and a git.sr.ht path whose third segment is
// `archive`. The path must be one bunHostedPathRe matches, with no `.` or `..` segment, so the
// path the URL parser gives the provider is the text.
func bunHostedTarball(host, path string) bool {
	if !bunHostedPathRe.MatchString(path) {
		return false
	}
	segments, third := 0, ""
	for rest := path[1:]; ; {
		segment, after, more := strings.Cut(rest, "/")
		if segment == "." || segment == ".." {
			return false
		}
		if segments++; segments == 3 {
			third = segment
		}
		if !more {
			break
		}
		rest = after
	}
	switch host {
	case "github.com":
		return segments >= 3 && third != "tree"
	case "gitlab.com":
		return strings.Contains(path[1:], "/-/") || strings.Contains(path[1:], "/archive.tar.gz")
	case "bitbucket.org":
		return third == "get"
	case "gist.github.com":
		return third == "raw"
	case "git.sr.ht":
		return third == "archive"
	}
	return false
}

// bunSafeFolderName reports whether is_safe_install_folder_name in dependency.rs at bun-v1.4.5 takes
// a package name: 1 to 511 bytes, each `/`-separated part 1 to 255 bytes and neither `.` nor `..`,
// with no backslash, `:`, ASCII control character or UTF-8 encoded C1 control character.
func bunSafeFolderName(name string) bool {
	if name == "" || len(name) > 511 {
		return false
	}
	partStart := 0
	for index := 0; index <= len(name); index++ {
		if index == len(name) || name[index] == '/' {
			if part := name[partStart:index]; part == "" || part == "." || part == ".." || len(part) > 255 {
				return false
			}
			partStart = index + 1
			continue
		}
		switch char := name[index]; {
		case char == '\\' || char == ':' || char < 0x20 || char == 0x7F:
			return false
		case char == 0xC2 && index+1 < len(name) && name[index+1] >= 0x80 && name[index+1] <= 0x9F:
			return false
		}
	}
	return true
}

// bunInstallScript reads the install-script mark from a package's metadata object: yes when its
// first `hasInstallScript` member, the one Bun's reader takes (ObjectJSON::get in ast/e.rs and
// deps_os_cpu_libc_bin_bundle_obj.get in bun.lock.rs at bun-v1.4.5), is `true`, and empty
// otherwise. A key in another case, such as `HASINSTALLSCRIPT`, is not that member. Bun 1.1.39
// through 1.4.3 write no such key, under the same lockfileVersion values as the versions that do,
// so an absent key, `false` or another value says nothing either way.
func bunInstallScript(metadata []byte) string {
	var mark []byte
	jsonMembers(metadata, func(key string, value []byte) bool {
		if key == "hasInstallScript" {
			mark = value
			return false
		}
		return true
	})
	if string(mark) == "true" {
		return installScriptYes
	}
	return ""
}

// sortedKeys returns the keys of a map in order, so which entries a cap keeps does not depend on
// map iteration.
func sortedKeys[Value any](values map[string]Value) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// bunPatchPathPlain reports whether a Bun patch path names a file on every platform: a path
// patchPathPlain reads as plain, or one starting with one `/` whose rest it reads so, as Bun reads
// an absolute path as written rather than joined to the project's directory (resolve_patchfile_path
// in patch_install.rs at bun-v1.4.5), so `/opt/p.patch` is a file and `/`, `/..` and `/a/` are
// not. A path starting with `//` is not plain: on Windows Bun reads `//server/share` as a UNC
// volume and normalizes it to the share's root directory (windows_volume_name_len_t and
// normalize_string_generic_tz in resolve_path.rs at bun-v1.4.5), which it fails to read as a patch.
func bunPatchPathPlain(name string) bool {
	return patchPathPlain(strings.TrimPrefix(name, "/"))
}
