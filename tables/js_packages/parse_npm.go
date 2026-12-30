package js_packages

import (
	"bytes"
	"encoding/json"
	"iter"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// npmPackage is the part of one `packages` entry this table reads. The empty key is the project
// itself, and a key outside any node_modules directory is a workspace member or the target of a
// link. Those entries declare dependencies, which are read into declared, and the project entry
// records its workspace patterns. The other entries do not need either. npmPackageOf reads it.
type npmPackage struct {
	Name, Version                          string
	Resolved                               npmLocation
	Integrity                              string
	Dev, Optional, DevOptional, Peer, Link bool
	HasInstallScript, InBundle             bool
	patched                                npmPatch
	declared                               map[string]string
	// linksRoot marks a link whose resolved is the empty path, the project itself, which arborist
	// writes for a dependency on the root package (metaFromNode in shrinkwrap.js).
	linksRoot bool
	// dropped marks an entry under node_modules that did not decode. It is counted and not
	// listed, and a declaration of its name still resolves to its directory.
	dropped bool
	// nameUnread and versionUnread mark an entry npmInTree does not take whose `name` or `version`
	// npm copied from its package.json as a value that is not a string, which Name or Version
	// leaves empty.
	nameUnread, versionUnread bool
	// resolvedUnread and integrityUnread mark a `resolved` or `integrity` npm copied from a
	// package.json's `_resolved` or `_integrity` as a value that is not a string, which Resolved
	// or Integrity leaves empty.
	resolvedUnread, integrityUnread bool
}

// npmLocation is a `resolved` value: a string, or false, which npm 6 writes for some packages
// (npm/cli issue 1138) and which records no location.
type npmLocation string

// The members of a `packages` entry or a version 1 `dependencies` entry that this table reads, by
// their index in npmMembers. The dependency maps and `workspaces` are read only for the project
// and a workspace member, and `dependencies` is also a version 1 entry's children. They come last,
// from npmMemberDependencies on, so npmReadPackages keeps only that tail for a key outside
// node_modules.
const (
	npmMemberName = iota
	npmMemberVersion
	npmMemberResolved
	npmMemberIntegrity
	npmMemberDev
	npmMemberOptional
	npmMemberDevOptional
	npmMemberPeer
	npmMemberLink
	npmMemberHasInstallScript
	npmMemberInBundle
	npmMemberPatched
	npmMemberDependencies
	npmMemberDevDependencies
	npmMemberPeerDependencies
	npmMemberOptionalDependencies
	npmMemberWorkspaces
	npmMemberCount
)

var npmMemberIndex = map[string]int{
	"name": npmMemberName, "version": npmMemberVersion, "resolved": npmMemberResolved,
	"integrity": npmMemberIntegrity, "dev": npmMemberDev, "optional": npmMemberOptional,
	"devOptional": npmMemberDevOptional, "peer": npmMemberPeer, "link": npmMemberLink,
	"hasInstallScript": npmMemberHasInstallScript, "inBundle": npmMemberInBundle,
	"patched":      npmMemberPatched,
	"dependencies": npmMemberDependencies, "devDependencies": npmMemberDevDependencies,
	"peerDependencies":     npmMemberPeerDependencies,
	"optionalDependencies": npmMemberOptionalDependencies, "workspaces": npmMemberWorkspaces,
}

// npmDeclarationMembers are the members that declare dependencies, by their key.
var npmDeclarationMembers = map[int]string{
	npmMemberDependencies: "dependencies", npmMemberDevDependencies: "devDependencies",
	npmMemberPeerDependencies:     "peerDependencies",
	npmMemberOptionalDependencies: "optionalDependencies",
}

// npmMembers are the raw values npmEntryMembers keeps, nil for a member the entry does not have,
// and the position of each among the entry's members, so declarations are read in the order of
// the decoded object's keys. JSON.parse keeps a repeated key at its first place with its last
// value (CreateDataProperty in ECMA-262 replaces a property's value without moving it), so the
// position is the first occurrence's and the value the last's.
type npmMembers struct {
	raw      [npmMemberCount][]byte
	position [npmMemberCount]int
}

// npmEntryMembers returns the raw value of each member npmMemberIndex names in the JSON object
// entry, nil for one it does not have, and reports false when entry is not an object. npm reads
// a lockfile with JSON.parse, which matches a key exactly and keeps the last value of a repeated
// key, so a key in another case is not read and only the last occurrence of one is kept, and
// only that occurrence's type decides whether the entry is one npm writes. A value is a slice of
// entry, not a copy. The entry is scanned once, whatever is read from it. A key jsonKey refuses,
// with an unpaired surrogate escape, names none of these members, as JSON.parse keeps it apart
// from every name read here, so it is passed over.
func npmEntryMembers(entry []byte) (npmMembers, bool) {
	var members npmMembers
	var seen [npmMemberCount]bool
	position := 0
	jsonMembers(entry, func(key string, value []byte) bool {
		if index, read := npmMemberIndex[key]; read {
			members.raw[index] = value
			if !seen[index] {
				members.position[index], seen[index] = position, true
			}
		}
		position++
		return true
	})
	return members, jsonObject(entry)
}

// npmString decodes a member npm writes as a string. An absent or null member is empty, as the
// zero value, and a value of another type reports false, as does a string with an unpaired
// surrogate escape, which JSON.parse keeps as a lone UTF-16 code unit and Go's decoder reads as
// U+FFFD, so a `resolved` of `"../\ud800"` would name the entry keyed `"../\ufffd"`.
func npmString(raw []byte, target *string) bool {
	if jsonNull(raw) {
		*target = ""
		return true
	}
	return jsonString(raw, target)
}

// npmCopiedString decodes a `name` or `version` as npmString does. When copied is set, it takes a
// value that is not a string, which npm copies from a package.json, as no value, and sets unread.
// A string npmString refuses is still refused.
func npmCopiedString(raw []byte, target *string, copied bool, unread *bool) bool {
	if npmString(raw, target) {
		return true
	}
	if !copied || raw[0] == '"' {
		return false
	}
	*target, *unread = "", true
	return true
}

// npmCopiedLocation decodes a `resolved` member as npmLocationOf does, and takes a value that is
// not a string, which npm copies from a package.json's `_resolved`, as no location, and sets
// unread. A string npmString refuses is still refused.
func npmCopiedLocation(raw []byte, target *npmLocation, unread *bool) bool {
	if npmLocationOf(raw, target) {
		return true
	}
	if raw[0] == '"' {
		return false
	}
	*target, *unread = "", true
	return true
}

// npmBool decodes a member npm writes as true or false. An absent or null member is false, and
// a value of another type reports false.
func npmBool(raw []byte, target *bool) bool {
	*target = string(raw) == "true"
	return jsonNull(raw) || *target || string(raw) == "false"
}

// npmLocationOf decodes a `resolved` member: a string, or false or null, which record no
// location. A value of another type, or a string npmString refuses, reports false.
func npmLocationOf(raw []byte, target *npmLocation) bool {
	if string(raw) == "false" {
		*target = ""
		return true
	}
	var text string
	ok := npmString(raw, &text)
	*target = npmLocation(text)
	return ok
}

// npmPatch is what tells a copy npm patched apart from another copy of the same tarball: the
// `integrity` of the `patched` record npm 12 writes, `{path, integrity}`, from the root's
// patchedDependencies, or empty for an entry with no record. arborist keys a patched package's
// directory in its linked store by that integrity (getKey in isolated-reifier.js at v12.2.3).
// An integrity that passes its check is kept as written, and any other as the SHA-256 of its
// text, an absent one as that of `undefined`, so two records that fail the check with one value
// are one patch and the value is not kept. npm writes the record as an object with a string integrity
// (resolvePatchedDependencies in patched-dependencies.js), so a record of another type, or with an
// integrity of another type, null included, is refused. arborist reads a null integrity as a
// value of its own, not as an absent one, and no npm writes it. A `path` that is not a string is
// refused too, and so is an integrity or path that npmString refuses for an unpaired surrogate
// escape. A record's path is not part of its identity. A null, false, empty string or zero record
// is no patch, as arborist reads any falsy value as none (`patched || null` in node.js at v12.2.3). The exact, last `patched` and `integrity` members are read, as
// JSON.parse in npm's reader keeps the last of a repeated key and matches a key's case.
type npmPatch string

// npmPatchOf reads the raw `patched` member of an entry, nil when it has none, as the patch it
// names. It reports false for a record npm does not write. The file is checked as JSON before
// any record is read.
func npmPatchOf(data []byte) (npmPatch, bool) {
	if jsonFalsy(data) {
		return "", true
	}
	if data[0] != '{' {
		return "", false
	}
	// The decoder reads a null member into a string as an empty one, so the member's type is
	// checked as written.
	// arborist interpolates the integrity into its linked store key, so an absent one keys as
	// the text `undefined`, apart from an empty string.
	raw := jsonMember(data, "integrity")
	integrity := "undefined"
	if raw != nil && !jsonString(raw, &integrity) {
		return "", false
	}
	var patchPath string
	pathRaw := jsonMember(data, "path")
	if pathRaw != nil && !jsonString(pathRaw, &patchPath) {
		return "", false
	}
	// Whether arborist could apply the record, by its path or its integrity, is not part of the
	// patch's identity: no npm file shows a record was applied, so every record reads patched
	// NULL, and two records with one integrity are one patch, as in arborist's store key.
	if validIntegrity(integrity) {
		return npmPatch("integrity:" + integrity), true
	}
	return npmPatch("digest:" + locationIdentity(integrity)), true
}

// npmPackageOf decodes one `packages` entry from the members npmEntryMembers returns. It reports
// false for an entry that is not an object or has a member of a type npm does not write. copied
// marks an entry npmInTree does not take, the project, a workspace member or a link target, whose
// `name` and `version` npm copies from that directory's package.json as they are there, of any
// type JavaScript reads as true (metaFromNode in arborist's shrinkwrap.js at v12.2.3), so a
// `package.json` with `"version": 1` gives an entry with that number. Such a value that is not a
// string is taken and not read: Name or Version is left empty, and nameUnread or versionUnread is
// set. npm copies an installed package's `name` and `version` the same way, so an entry under a
// node_modules directory in the project has them in any form npmWriterForm takes too, and one that
// is not a string there reports false, so the entry is counted as dropped. npm 7 to 10 copy any
// package's `_resolved` and `_integrity` too (the Node constructor in arborist's node.js and
// metaFromNode in shrinkwrap.js at v10.9.4), so a `resolved` or `integrity` that is not a string
// is taken and not read, and resolvedUnread or integrityUnread is set.
func npmPackageOf(raw []byte, copied bool) (npmPackage, npmMembers, bool) {
	var entry npmPackage
	all, isObject := npmEntryMembers(raw)
	members := all.raw
	if !isObject {
		return entry, all, false
	}
	ok := npmCopiedString(members[npmMemberName], &entry.Name, copied, &entry.nameUnread) &&
		npmCopiedString(members[npmMemberVersion], &entry.Version, copied, &entry.versionUnread) &&
		npmCopiedLocation(members[npmMemberResolved], &entry.Resolved, &entry.resolvedUnread) &&
		npmCopiedString(members[npmMemberIntegrity], &entry.Integrity, true, &entry.integrityUnread) &&
		npmBool(members[npmMemberDev], &entry.Dev) &&
		npmBool(members[npmMemberOptional], &entry.Optional) &&
		npmBool(members[npmMemberDevOptional], &entry.DevOptional) &&
		npmBool(members[npmMemberPeer], &entry.Peer) &&
		npmBool(members[npmMemberLink], &entry.Link) &&
		npmBool(members[npmMemberHasInstallScript], &entry.HasInstallScript) &&
		npmBool(members[npmMemberInBundle], &entry.InBundle)
	// arborist loads no `patched` record onto a link (#loadLink in load-virtual.js at v12.2.3),
	// so a link's record, of any type, is not read.
	if ok && !entry.Link {
		entry.patched, ok = npmPatchOf(members[npmMemberPatched])
	}
	// An absent resolved and an empty one both decode as empty, so a link to the project itself
	// is told by the member as written.
	entry.linksRoot = ok && entry.Link && string(members[npmMemberResolved]) == `""`
	return entry, all, ok
}

// npmDependencyV1 is one version 1 `dependencies` entry, without its children.
type npmDependencyV1 struct {
	Version     string
	Resolved    npmLocation
	Integrity   string
	Dev         bool
	Optional    bool
	DevOptional bool
	Peer        bool
	// resolvedUnread and integrityUnread are npmPackage's.
	resolvedUnread, integrityUnread bool
}

const nodeModules = "node_modules/"

// underNodeModules reports whether a path relative to the project has a node_modules directory as
// one of its components, so a workspace directory such as my-node_modules/x is not taken for one.
func underNodeModules(key string) bool { return lastNodeModules(key) >= 0 }

// npmInTree reports whether a path npm writes relative to the project is under a node_modules
// directory in the project, where a package is in the project's own tree and is listed by its own
// key. A path above the project, or on another Windows drive or share, can have a node_modules
// directory of its own, as `../q/node_modules/foo` does, and still be a workspace member or a
// link's target, so underNodeModules alone does not say which an entry is.
func npmInTree(path string) bool {
	return underNodeModules(path) && npmPlaceOf(path) == npmPlaceInside
}

// npmStoreTargetRe matches the key npm's linked install strategy writes for a store package,
// node_modules/.store/<key>/node_modules/<name> at the project root, where the key starts with
// the package's name, a scoped one's slash included (getKey in arborist's isolated-reifier.js).
var npmStoreTargetRe = regexp.MustCompile(
	`^node_modules/\.store/(@[^/]+/)?[^/]+/node_modules/(@[^/]+/)?[^/]+$`)

// lastNodeModules returns the index of the last `node_modules/` component of a path, at its start
// or after a slash, or -1 when it has none.
func lastNodeModules(key string) int {
	for end := len(key); ; {
		position := strings.LastIndex(key[:end], nodeModules)
		if position <= 0 || key[position-1] == '/' {
			return position
		}
		end = position
	}
}

// npmDeclared is how the project and its workspace members declare the package at one
// node_modules key: the most direct relationship and the broadest declared type.
type npmDeclared struct {
	relationship, dependencyType string
}

// npmDeclarationGroups are the dependency maps a project entry declares, with the dependency type
// each gives.
var npmDeclarationGroups = map[string]string{
	"devDependencies": dependencyTypeDev, "peerDependencies": dependencyTypePeer,
	"optionalDependencies": dependencyTypeOptional, "dependencies": dependencyTypeProd,
}

// parseNPM reads the packages of a package-lock.json or npm-shrinkwrap.json, lockfile versions 1
// to 4. A file with no lockfileVersion, as npm 2 to 4 wrote for a shrinkwrap, has the version 1
// layout. The version picks the one map that is read: `packages` for version 2 to 4, even when
// it is empty, and `dependencies` for version 1 or for a version 2 to 4 file whose `packages` is
// absent or a value JavaScript reads as false. A version 1 file with another `packages` is not
// modeled. The top level must be a JSON object.
//
// npm 12 writes version 4 in place of 3 when an entry has a `patched` record, from the root's
// `patchedDependencies`, or a `packageExtensionsApplied` or `npmExtensionApplied` record, or the
// root entry has a `packageExtensionsHash` or `npmExtensionHash` (Shrinkwrap.commit in arborist's
// shrinkwrap.js at v12.2.3). It writes the version 3 layout with those fields added, and its
// reader reads version 4 as it reads 3 and refuses a later version. A patch applies only to a
// registry package and leaves its `resolved` and `integrity` those of the registry tarball, so the
// row is that tarball, and the `patched` record is read only to keep a patched copy apart from an
// unpatched one. An extension adds dependencies to a fetched package's manifest, never to the
// project or a workspace member, so no other added field changes a row and none is read.
func parseNPM(data []byte) parseResult { return parseNPMLock(data, false) }

// parseNPMHidden reads the packages of node_modules/.package-lock.json, the hidden lockfile npm 7
// and later write after an install. It has the `packages` layout, keyed by install path, and no
// entry for the project root and no `dependencies`, so no relationship is reported. npm 7.0 to
// 8.0 write it at version 2, the one version their arborist (1.0.0 to 3.0.0) writes for any file,
// and npm 8.1 and later at version 3 (`hiddenLockfile ? 3` in arborist 4.0.1's shrinkwrap.js), so
// another version is not read.
func parseNPMHidden(data []byte) parseResult { return parseNPMLock(data, true) }

// parseNPMLock reads either. With hidden set, it admits only lockfile versions 2 and 3, because
// npm 12 writes the hidden lockfile at version 3 whatever its entries record (the Shrinkwrap
// constructor and Shrinkwrap.commit in arborist's shrinkwrap.js at v12.2.3).
//
// The file is checked as JSON first, and then each record is decoded on its own, so the memory a
// parse takes is bounded by maxRecordsPerFile rather than by the number of records in the file.
func parseNPMLock(data []byte, hidden bool) parseResult {
	written := data
	// npm reads the file through json-parse-even-better-errors, which removes a byte order mark.
	data = devclients.StripBOM(data)
	// arborist reads the file with parse-conflict-json, which reads a file that has a run of seven
	// `<`, one of seven `=` and one of seven `>` anywhere as a git merge conflict and merges the two
	// sides it splits out by line (isDiff and parseConflictJSON in parse-conflict-json 6, which
	// Shrinkwrap.load calls at v12.2.3 and v11.6.4), so such a file, which git leaves after a
	// merge and npm reads, is not modeled, rather than malformed or read as one JSON document.
	if npmConflictDiff(data) {
		return parseResult{FormUnmodeled: true}
	}
	if result, refused := refusedJSON(data); refused {
		return result
	}
	var versionRaw, packagesRaw, dependenciesRaw []byte
	// A top-level key jsonKey refuses names none of these, as npmEntryMembers says of an entry's.
	jsonMembers(data, func(key string, value []byte) bool {
		switch key {
		case "lockfileVersion":
			versionRaw = value
		case "packages":
			packagesRaw = value
		case "dependencies":
			dependenciesRaw = value
		}
		return true
	})
	// arborist fails to load a top level of null, as it does a file that is not JSON: Shrinkwrap.load
	// destructures the parsed value in inferFormattingOptions, which throws for null, and records
	// a loading error and reads no lockfile (shrinkwrap.js at v12.2.3 and v11.6.4). It reads any
	// other top level that is not an object as a lockfile with no packages, which npm never
	// writes, so such a file is not modeled.
	if !jsonObject(data) {
		if jsonNull(bytes.TrimSpace(data)) {
			return parseResult{Malformed: true}
		}
		return parseResult{FormUnmodeled: true}
	}
	// arborist compares the version with 4 and reads the file whatever else it is (Shrinkwrap.load
	// at v12.2.3, which refuses a version past 4, and v11.6.4, which has no check), and npm writes
	// an integer, so a version that is neither a number nor null, such as `"3"` or `true`, and one
	// written with a fraction or an exponent, such as `3.0` or `3e0`, which JSON.parse reads as
	// that number, are not modeled. npm writes the hidden lockfile only at version 2 or 3, and
	// arborist reads one with no version or a null one, so that is not modeled either.
	if !jsonNull(versionRaw) && (!jsonNumber(versionRaw) || !jsonPlainInteger(versionRaw)) ||
		hidden && jsonNull(versionRaw) {
		return parseResult{FormUnmodeled: true}
	}
	// A version written as 0, which arborist reads as it reads none and npm never writes, is
	// outside 1 to 4 like any other, and so is an integer outside 64 bits, whichever sign it has.
	var lockfileVersion int64
	if !jsonNull(versionRaw) {
		parsed, err := strconv.ParseInt(string(versionRaw), 10, 64)
		if err != nil || parsed < 1 {
			return parseResult{Unsupported: true}
		}
		lockfileVersion = parsed
	}
	if lockfileVersion > 4 || (hidden && (lockfileVersion < 2 || lockfileVersion > 3)) {
		return parseResult{Unsupported: true}
	}
	// npm writes the file with JSON.stringify in the forms npmWriterForm checks, and a file in any
	// other form is not modeled, whatever arborist reads of it. In those forms a version 2 to 4
	// file has `packages` as an object and a version 1 file or one with no version has none, so
	// only the second is read for `dependencies`, as Shrinkwrap.load reads it (`data.dependencies
	// && !data.packages` in shrinkwrap.js at v12.2.3 and v11.6.4).
	if at := npmWriterForm(written, lockfileVersion, hidden); at >= 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lineAt(written, int64(at))}
	}
	legacy := lockfileVersion < 2
	declared := ""
	if lockfileVersion > 0 {
		declared = strconv.FormatInt(lockfileVersion, 10)
	}
	gathered := newCollector(declared)
	var budget recordBudget
	if !legacy {
		packages, workspaces, refusal := npmReadPackages(packagesRaw, &budget)
		if refusal.unmodeled {
			return parseResult{FormUnmodeled: true}
		}
		for range refusal.dropped {
			gathered.drop()
		}
		// npm 12 writes a regular lockfile with a patch record at version 4 so that older
		// clients refuse it (Shrinkwrap.commit in arborist's shrinkwrap.js at v12.2.3), but npm
		// 11 and earlier never apply a patch and read any version: Shrinkwrap.load at v11.6.4 has
		// no version check, which v12.2.3 adds only for versions past 4. So `npm ci` with npm 11
		// installs the unpatched tarball from that file and leaves it as it is, and a record in
		// a regular file, at any version, is not known applied. Nor is one in the hidden
		// lockfile: `npm install --package-lock-only` builds the ideal tree with its patch
		// records, skips extraction and patching (#reifyPackages returns early), and still saves
		// that tree as the hidden lockfile of an existing node_modules (reify in reify.js at
		// v12.2.3), so the record cannot tell a patched copy from one left as it was.
		gathered.result.WorkspaceLimit = npmPackages(gathered, packages, workspaces, &budget)
		if gathered.result.FormUnmodeled {
			return parseResult{FormUnmodeled: true}
		}
	} else {
		npmDependenciesV1(gathered, dependenciesRaw, &budget)
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// npmConflictDiff reports whether parse-conflict-json reads data as a git merge conflict: it has
// seven `<` in a row, seven `=` in a row and seven `>` in a row, anywhere.
func npmConflictDiff(data []byte) bool {
	return bytes.Contains(data, []byte("<<<<<<<")) && bytes.Contains(data, []byte("=======")) &&
		bytes.Contains(data, []byte(">>>>>>>"))
}

// npmRefusal is what npmReadPackages withholds: the whole `packages` object, not modeled, or the
// members under node_modules it counts as dropped and keeps no record of.
type npmRefusal struct {
	unmodeled bool
	dropped   int
}

// npmReadPackages decodes the entries of a version 2 or 3 `packages` object one at a time, at most
// maxRecordsPerFile of them, and reads the declarations of the project, each entry outside
// node_modules and each link's target above the project, and the workspace patterns of the project
// entry, at most maxRecordsPerFile names. A package's entry that is not an object or has a field
// of a type npm does not write is marked dropped, because each entry decodes on its own. A
// package's entry is one npmInTree takes, and one under a node_modules directory outside the
// project that no link names. Such an entry anywhere else, the project, a workspace member or a
// link target, whose declarations decide every relationship, makes the object not modeled:
// arborist loads it as it is, an array or a flag of another type such as `"dev": "yes"` included
// (#loadNode in load-virtual.js at v12.2.3 and v11.6.4 reads each flag with `!!`), and does not
// refuse the file for it. arborist walks a `packages` value that is neither an object nor a value
// JavaScript reads as false with Object.entries in loadVirtual (load-virtual.js at v12.2.3 and
// v11.6.4), which reads no entry of `true`, a number or `[]` and an entry keyed by each index of a
// string or a non-empty array, so such a value is not modeled.
//
// JSON.parse reads an unpaired UTF-16 surrogate escape as one code unit, so `"\ud800"` and
// `"\ufffd"` are two keys or values to npm and one to Go's decoder. A key under node_modules with
// one in the project's tree, which jsonKey refuses, is counted in dropped, and any other key with
// one, or an entry that is not a package's with one anywhere in its value, makes the object not
// modeled, since the entry may be a workspace member whose declarations decide every relationship.
func npmReadPackages(raw []byte, budget *recordBudget) (map[string]npmPackage, npmWorkspaces, npmRefusal) {
	packages := make(map[string]npmPackage)
	var workspaces npmWorkspaces
	var refusal npmRefusal
	// arborist reads a `packages` JavaScript reads as false as an empty one (`data.packages || {}`
	// in Shrinkwrap.load at v12.2.3 and v11.6.4).
	if jsonFalsy(raw) {
		return packages, workspaces, refusal
	}
	// JSON.parse keeps the last value of a repeated key, so of a key `packages` repeats only the
	// last entry is kept, as for a version 1 level. One pass decodes each member as it is read, so
	// each key is decoded and kept once, and a later occurrence replaces the entry, the project's
	// workspace patterns and a refusal an earlier one gave. The first maxRecordsPerFile members
	// are read, and a member after them, whose key can repeat one already read, stops the read and
	// truncates the file, as the record cap does. Only the occurrence npm keeps of a key outside
	// node_modules has its declarations read and charged to the name budget, after the read and at
	// the place each key first takes, as JSON.parse orders the keys, so a replaced one cannot
	// spend the names the kept one declares.
	read := 0
	// outside lists each key npmInTree does not take once, at the place the key first takes, with
	// the declaring members of its last occurrence, which keptAt finds by key. A later occurrence
	// overwrites its key's record in place, so a key the file repeats costs one record, and each
	// record keeps only the members from `dependencies` on, which are all that is read after the
	// read. A key under a node_modules directory outside the project, as `../q/node_modules/foo`,
	// is a workspace member's or a link's target when a link names it and a package's otherwise,
	// which is known only after the read, so unmodeled holds what a target there is refused for.
	type outsideKept struct {
		key       string
		unmodeled bool
		raw       [npmMemberCount - npmMemberDependencies][]byte
		at        [npmMemberCount - npmMemberDependencies]int
	}
	var outside []*outsideKept
	keptAt := make(map[string]*outsideKept)
	isObject := jsonEachMember(raw, func(rawKey []byte, key string, keyRead bool, value []byte) bool {
		if read >= maxRecordsPerFile {
			budget.recordsSpent = true
			return false
		}
		read++
		if !budget.record() {
			return false
		}
		if !keyRead {
			// Go's decoder reads each lone surrogate as U+FFFD, which is no `/` and no letter, so
			// the decoded key is in the place npm's is. No key the table reads equals the refused
			// one, so it replaces no entry and none replaces it.
			var lossy string
			_ = json.Unmarshal(rawKey, &lossy)
			if npmInTree(lossy) {
				refusal.dropped++
			} else {
				refusal.unmodeled = true
			}
			return true
		}
		inTree := npmInTree(key)
		entry, entryMembers, decoded := npmPackageOf(value, !inTree)
		if !decoded {
			entry = npmPackage{dropped: true}
		}
		packages[key] = entry
		if inTree {
			return true
		}
		kept := keptAt[key]
		if kept == nil {
			kept = &outsideKept{key: key}
			keptAt[key] = kept
			outside = append(outside, kept)
		}
		kept.unmodeled = !decoded || !surrogatesPaired(value)
		copy(kept.raw[:], entryMembers.raw[npmMemberDependencies:])
		copy(kept.at[:], entryMembers.position[npmMemberDependencies:])
		return true
	})
	// Declarations are read from the occurrence npm keeps, in the order of the decoded object's
	// keys, which JSON.parse keeps at the place each key first takes.
	refused := false
	linked := npmLinkTargets(packages)
	for _, each := range outside {
		entry := packages[each.key]
		if underNodeModules(each.key) && !linked[each.key] {
			// A package outside the project has a name and a version that are strings, as one in
			// the project's tree does, or is counted as dropped.
			if entry.nameUnread || entry.versionUnread {
				packages[each.key] = npmPackage{dropped: true}
			}
			continue
		}
		if each.unmodeled {
			refused = true
			delete(packages, each.key)
			continue
		}
		var members npmMembers
		copy(members.raw[npmMemberDependencies:], each.raw[:])
		copy(members.position[npmMemberDependencies:], each.at[:])
		declared, declaredModeled := npmDeclarations(members, budget)
		if !declaredModeled {
			refused = true
			delete(packages, each.key)
			continue
		}
		entry.declared = declared
		packages[each.key] = entry
		// The project entry's workspace patterns are expanded right after its declarations,
		// once, for the occurrence npm keeps, so a later entry's declarations cannot spend the
		// names they cost and turn a workspace link into a local package.
		if each.key == "" {
			workspaces = npmWorkspacePatterns(members.raw[npmMemberWorkspaces], budget)
		}
	}
	// A refusal decided before the record cap stopped the read is provisional, as a later
	// occurrence of its key can replace it, so the refused entry is left out and the file is
	// truncated, not withheld.
	refusal.unmodeled = refusal.unmodeled || !isObject || !budget.recordsSpent && refused
	return packages, workspaces, refusal
}

// npmLinkTargets returns the key of every link's target.
func npmLinkTargets(packages map[string]npmPackage) map[string]bool {
	targets := make(map[string]bool)
	for _, entry := range packages {
		if entry.Link {
			targets[string(entry.Resolved)] = true
		}
	}
	return targets
}

// npmDeclarations maps the names an entry's dependency maps declare to their dependency type, as
// declaredDependencyType picks it for a name in several maps. arborist reads a map JavaScript
// reads as false, absent, null, false, "" or a zero number, as an empty one (`Object.entries(deps
// || {})` and `pd && typeof pd === 'object'` in node.js at v12.2.3 and v11.6.4). It walks any other
// value that is not an object with Object.entries, which reads no name of `true`, a number or an
// empty array, so such a map, which npm copies from a package.json as it is there, declares
// nothing, and a name for each index of a string or another array, so modeled is false for such a
// map. npm's JSON
// reader keeps the last value of a repeated key, so of a dependency map the entry repeats only the
// last is read, in the order of the last occurrences.
func npmDeclarations(members npmMembers, budget *recordBudget) (names map[string]string, modeled bool) {
	type group struct {
		key      string
		raw      []byte
		position int
	}
	var groups []group
	for index, key := range npmDeclarationMembers {
		if members.raw[index] != nil {
			groups = append(groups, group{key, members.raw[index], members.position[index]})
		}
	}
	sort.Slice(groups, func(first, second int) bool {
		return groups[first].position < groups[second].position
	})
	names = make(map[string]string)
	for _, each := range groups {
		switch {
		case jsonFalsy(each.raw), string(each.raw) == "true", jsonNumber(each.raw),
			each.raw[0] == '[' && len(bytes.TrimSpace(each.raw[1:len(each.raw)-1])) == 0:
		case each.raw[0] != '{':
			return names, false
		default:
			depType := npmDeclarationGroups[each.key]
			jsonMembers(each.raw, func(name string, _ []byte) bool {
				if _, seen := names[name]; !seen && !budget.name() {
					return false
				}
				names[name] = declaredDependencyType(names[name], depType)
				return true
			})
		}
	}
	return names, true
}

// npmAllAbove reports whether a path npm writes is of `..` directories alone, as `../..` is.
func npmAllAbove(key string) bool {
	return key == ".." || strings.HasSuffix(key, "/..")
}

// npmPackages lists the entries of a version 2 or 3 `packages` map. A dependency is direct_root
// when the project root, the entry with the empty key, declares it and direct_workspace when only
// a workspace member does. The lockfile has the entry of the project to say so, but the position
// of the key alone does not, because npm installs an indirect dependency at the top of
// node_modules when no other version conflicts with it. The project entry can come anywhere in
// the file, so relationships are resolved after every entry is read.
// npm writes hasInstallScript on a package only when it is true, so its absence is a recorded no.
// A package a project declares in both peerDependencies and devDependencies is peer, although npm
// writes only the dev flag for it.
//
// npm records a workspace member and a `file:` directory dependency the same way: a link entry
// under node_modules whose `resolved` is the target's path, and an entry for the target keyed by
// that path. A target that is a workspace member is the project's own code and is not listed.
// Any other target is listed as a local package, from its own entry, without following the link.
// npm writes the dev, optional, devOptional and peer flags of a linked package on the target
// entry and only `resolved` and `link` on the link, so the target's flags give the dependency
// type. A link whose target has none of them keeps the link's own. It returns the workspace bound
// that kept a pattern out or a match from being made, or 0.
//
// A member's declared name resolves as arborist's Node.resolve does, to the nearest node_modules
// directory that has the package: the member's own, then that of each recorded directory above
// it, its fsParent chain, nearest first (the root setter and resolve in node.js at v12.2.3,
// v11.6.4, v9.9.4 and v8.19.4). The project is the last directory above a member in it. It is not
// above a member `../` names, such as `../ws`, so no name of that member resolves in the project's
// node_modules, and npm installs nothing for one that resolves nowhere (#resolveLinks in
// build-ideal-tree.js). Each directory above a member that is looked up, and each lookup of a name
// in one, is charged to budget as a declared name. A member's names are looked up in sorted order,
// so every query charges the same lookups, and a name whose lookup the budget refuses before a
// directory has it is not declared, because a farther copy is the answer only when every nearer
// directory was checked. A name longer than a package
// name sets gathered's FormUnmodeled.
func npmPackages(gathered *collector, packages map[string]npmPackage,
	workspaces npmWorkspaces, budget *recordBudget) int64 {
	// packagesCut is set when the record cap stopped npmReadPackages, so a later occurrence of a
	// key it read, which JSON.parse keeps over the earlier one, can add a patch record the read
	// did not see.
	packagesCut := budget.recordsSpent
	// npm writes a link entry only where a package is installed, under node_modules (metaFromNode
	// and Shrinkwrap.commit in arborist's shrinkwrap.js at v12.2.3). arborist loads the project
	// entry as the project whatever its link flag, and any other entry with one as a link at its
	// key, refusing the file when the link's target has no entry (loadVirtual and #resolveLinks
	// in load-virtual.js at v12.2.3 and v11.6.4), so a link outside node_modules, the project
	// entry included, is not modeled. npm writes a link's target as the real path of the directory
	// it links to (metaFromNode in shrinkwrap.js), which is never a link, and arborist resolves the
	// links in the file's order, so a link to an entry that is itself a link binds to that link only
	// when the target comes first, and is refused otherwise (EMISSINGTARGET), and such a link is not
	// modeled either.
	for key, entry := range packages {
		if !entry.Link {
			continue
		}
		if target, recorded := packages[string(entry.Resolved)]; !underNodeModules(key) ||
			!entry.linksRoot && recorded && target.Link {
			gathered.result.FormUnmodeled = true
			return workspaces.limit
		}
	}
	// A link's target npmInTree takes is listed by its own key rather than through the link, the
	// store npm's linked install strategy writes included: it is a package in the tree, and
	// arborist links a `file:` dependency to the package already at the path it names, such as a
	// registry package's `file:../foo` beside it (#nodeFromEdge in build-ideal-tree.js and the
	// root setter in node.js at v12.2.3). The link adds no row, and the target has the name,
	// location, integrity and patch record of its own entry, and is counted once when it cannot be
	// listed.
	//
	// linkedOnly reports whether nothing in the entry of a target npmInTree takes says where the
	// package came from, so it is known only as the directory a link names. npm writes `inBundle`
	// for a package from its parent's tarball and `patched` for one from the registry.
	linkedOnly := func(target string, entry npmPackage) bool {
		return entry.Resolved == "" && entry.Integrity == "" && !entry.resolvedUnread &&
			!entry.integrityUnread && !entry.InBundle && len(entry.patched) == 0 &&
			!npmStoreTargetRe.MatchString(target)
	}
	keys := make([]string, 0, len(packages))
	// direct is, by node_modules key, the most direct declaration and the broadest declared type.
	direct := make(map[string]npmDeclared)
	_, hasRoot := packages[""]
	for key := range packages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	declare := func(target, relationship, declaredType string) {
		declared := direct[target]
		if relationshipRank[relationship] > relationshipRank[declared.relationship] {
			declared.relationship = relationship
		}
		declared.dependencyType = declaredDependencyType(declared.dependencyType, declaredType)
		direct[target] = declared
	}
	// A file without the project entry records no workspace patterns, so a target in the project is
	// taken as a member and one outside it is not, although a pattern such as `../ws` can name one
	// there (mapWorkspaces in @npmcli/map-workspaces). With the entry, a target on
	// another Windows drive or share is not one either, whatever the patterns: npm looks for
	// members from the project's directory (mapWorkspaces in @npmcli/map-workspaces), and a
	// wildcard matches such a path's text. Each target is matched once, so a match bound reached
	// between the two passes below does not decide one target two ways.
	members := make(map[string]bool)
	member := func(target string) bool {
		place := npmPlaceOf(target)
		if !hasRoot || place == npmPlaceDrive || place == npmPlaceShare {
			return place == npmPlaceInside
		}
		matched, decided := members[target]
		if !decided {
			matched = workspaces.match(target)
			members[target] = matched
		}
		return matched
	}
	linkTargets := npmLinkTargets(packages)
	// climb is the longest recorded path of `..` directories alone, which has every such path, so the
	// walk up from a member above the project ends at the farthest one the file records.
	climb := ""
	for _, key := range keys {
		if len(key) > len(climb) && npmAllAbove(key) {
			climb = key
		}
	}
	// lookup holds the nested key a declared name is looked up under, reused for every name.
	var lookup []byte
	for _, key := range keys {
		entry := packages[key]
		if entry.Link || underNodeModules(key) && (npmInTree(key) || !linkTargets[key]) ||
			key != "" && !member(key) {
			continue
		}
		// A declared name resolves to the nearest node_modules directory that has the package,
		// the member's own, then each recorded directory's above it, then the one at the top for
		// a member in the project.
		relationship := relationshipDirectWorkspace
		if key == "" {
			relationship = relationshipDirectRoot
		}
		// A key longer than a resolved location is not combined with a name, and neither is a path of
		// `..` directories as long above a member, so where the member's names resolve is not
		// established. They are not declared, rather than taken for the copy at the top, and the
		// file is truncated.
		above := npmPlaceOf(key) == npmPlaceAbove
		if len(key) > maxResolvedLen || above && len(climb) > maxResolvedLen {
			budget.namesSpent = true
			continue
		}
		var enclosing []string
		refused := false
		for parent := key; ; {
			// The directory above `..` is `../..`, and above any other path is the path without its
			// last name.
			if npmAllAbove(parent) {
				if len(parent) >= len(climb) {
					break
				}
				parent = climb[:len(parent)+len("/..")]
			} else if slash := strings.LastIndexByte(parent, '/'); slash >= 0 {
				parent = parent[:slash]
			} else {
				break
			}
			if !budget.name() {
				refused = true
				break
			}
			if _, recorded := packages[parent]; recorded {
				enclosing = append(enclosing, parent)
			}
		}
		names := make([]string, 0, len(entry.declared))
		for name := range entry.declared {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			declaredType := entry.declared[name]
			// A name longer than a package name can be is not combined with the key, so a long
			// string repeated over many declarations costs no memory. npm installs such a name,
			// which npm-package-arg takes with a warning (validForOldPackages in
			// validate-npm-package-name, which npm 11.6.4 and 12.2.3 bundle), as an alias of a
			// package whose name is in the grammar, so where it resolves is not established and
			// the file is not modeled.
			if len(name) > maxNameLen {
				gathered.result.FormUnmodeled = true
				continue
			}
			target := nodeModules + name
			found, nameRefused := false, refused
			for index := -1; index < len(enclosing); index++ {
				directory := key
				if index >= 0 {
					if !budget.name() {
						nameRefused = true
						break
					}
					directory = enclosing[index]
				}
				// The project's own directory is the top, which target already names. Each other
				// nested key is built in lookup, which a map lookup of its bytes does not copy, so
				// a member key of up to maxResolvedLen bytes costs no memory per declared name, and
				// only a key that is in the file is copied out.
				if directory == "" {
					continue
				}
				lookup = append(append(append(lookup[:0], strings.TrimPrefix(directory, "/")...), '/'), target...)
				if _, held := packages[string(lookup)]; held {
					target, found = string(lookup), true
					break
				}
			}
			if !found && (nameRefused || above) {
				continue
			}
			declare(target, relationship, declaredType)
			// npm's linked install strategy writes the declared name as a link into
			// node_modules/.store, and the link's target is the entry that is listed, as it is
			// for a link to a package npm fetched into the project's node_modules.
			if linked := packages[target]; linked.Link && npmInTree(string(linked.Resolved)) {
				declare(string(linked.Resolved), relationship, declaredType)
			}
		}
	}
	for _, key := range keys {
		entry := packages[key]
		position := lastNodeModules(key)
		// The project itself, a workspace member and a link's target outside every node_modules
		// are not listed by their own key, and neither is a target outside the project. Such a
		// target is listed through the link to it.
		if position < 0 || linkTargets[key] && !npmInTree(key) {
			continue
		}
		linkedDirectory := linkTargets[key] && linkedOnly(key, entry)
		// npm's linked install strategy writes an empty entry for each node_modules/.store/<key>
		// directory (#saveLinkedHiddenLockfile in reify.js at v12.2.3), whose key ends at the
		// store's directory with no node_modules after it, and whose packages are under its own
		// node_modules. It is not a package, and only a dependency flag can be on the placeholder
		// loadActual makes for the directory. npm keeps no package there, so an entry that
		// describes one is not modeled, unless it is only the directory a link names.
		if strings.HasPrefix(key[position+len(nodeModules):], ".store/") && !linkedDirectory {
			if entry.dropped || entry.Link || entry.Name != "" || entry.Version != "" ||
				entry.Resolved != "" || entry.Integrity != "" || entry.resolvedUnread || entry.integrityUnread {
				gathered.result.FormUnmodeled = true
				return workspaces.limit
			}
			continue
		}
		if entry.dropped {
			gathered.drop()
			continue
		}
		keyName := packageNameAt(key[position+len(nodeModules):])
		name := keyName
		dependencyType := npmDependencyType(entry.Dev, entry.Optional || entry.DevOptional, entry.Peer)
		found := candidate{name: name, version: entry.Version, resolved: string(entry.Resolved),
			integrity: entry.Integrity, integrityUnread: entry.integrityUnread,
			locationUnread: entry.resolvedUnread, dependencyType: dependencyType,
			installScript: installScriptNo}
		// A linked directory has the target's key as its location, so two directories with one
		// name and version stay two rows, and a credential format in the path is counted.
		if linkedDirectory {
			found.resolved, found.kind = "file:"+key, kindLocal
		}
		if entry.Link {
			// A target npmInTree takes is listed by its own key. A link to the project itself, as
			// to a workspace member, is the project's own code.
			target := string(entry.Resolved)
			// A link to a package under a node_modules directory, such as the linked install
			// strategy's store, whose target has no entry would be listed nowhere. npm writes one
			// only with its target (#processDeps in isolated-reifier.js at v12.2.3), and arborist
			// refuses a file with one (EMISSINGTARGET in load-virtual.js), so it is counted.
			if _, recorded := packages[target]; !recorded && underNodeModules(target) {
				gathered.drop()
				continue
			}
			if npmInTree(target) || (target != "" && member(target)) || entry.linksRoot {
				continue
			}
			// A target that did not decode is counted once, here, as linkTargets keeps it from
			// being counted by its own key.
			// A target whose `name` npm copied as a value that is not a string is not listed
			// under another name, and is counted too. One whose `version` is such a value has
			// none to read, and is skipped below as a target with no version is.
			linked, recorded := packages[target]
			if target == "" || !recorded || linked.dropped || linked.nameUnread {
				gathered.drop()
				continue
			}
			entry.Name, entry.Version = linked.Name, linked.Version
			// npm reads the name of an entry with no `name` from its directory (#loadNode in
			// load-virtual.js at v12.2.3), which is the package's under a node_modules directory.
			// npm 7 to 9 leave out the name of a directory elsewhere when it is the link's, so
			// the link's name stays for one.
			if at := lastNodeModules(target); entry.Name == "" && at >= 0 {
				entry.Name = packageNameAt(target[at+len(nodeModules):])
			}
			entry.HasInstallScript = linked.HasInstallScript
			// The target is checked as a `file:` location, so a credential format in it is
			// counted, and only the local kind is reported.
			found.version, found.resolved, found.integrity = linked.Version, "file:"+target,
				linked.Integrity
			found.integrityUnread = linked.integrityUnread
			// Every link to one target has the target's key as resolved, so links to one
			// directory merge and links to two stay apart.
			found.kind = kindLocal
			if linked.Dev || linked.Optional || linked.DevOptional || linked.Peer {
				found.dependencyType = npmDependencyType(linked.Dev,
					linked.Optional || linked.DevOptional, linked.Peer)
			}
		}
		// A link's target is a path from the project, `vendor/local`, and a copied `file:`
		// package's resolved is the same path after `file:` (consistentResolve in arborist's
		// shrinkwrap.js), so both key by the clean path, and one directory is one entry.
		if after, isFile := strings.CutPrefix(found.resolved, "file:"); isFile {
			found.identity = locationIdentity(path.Clean(after))
		}
		// A copy npm patched is another artifact than an unpatched copy of the same tarball, so
		// the record keeps it apart. arborist loads no `patched` record onto a link (#loadLink in
		// load-virtual.js at v12.2.3), but it can write one on the link's target, whose only
		// edge is the link's (resolvePatchedDependencies in patched-dependencies.js), so a row
		// listed through a link has its target's record. No file says a record was
		// applied (see parseNPMLock), so a record leaves patched unknown. When the record cap
		// stopped the read, a later occurrence of the key may carry a record, or not be a link,
		// so no entry is known unpatched, as for Bun's capped patch set.
		if entry.Link {
			entry.patched = packages[string(entry.Resolved)].patched
		}
		found.patch = string(entry.patched)
		found.patchUnknown = found.patch != ""
		found.patchUnknown = found.patchUnknown || packagesCut
		// An aliased dependency, and a link target, record the package's name in `name`.
		if entry.Name != "" {
			found.name = entry.Name
		}
		if entry.HasInstallScript {
			found.installScript = installScriptYes
		}
		if hasRoot {
			found.relationship = relationshipIndirect
			if declared := direct[key]; declared.relationship != "" {
				found.relationship = declared.relationship
				// npm loads a package's devDependencies after its peerDependencies, so a
				// package declared in both has a dev edge and the dev flag, and no peer flag.
				if found.dependencyType == dependencyTypeDev &&
					declared.dependencyType == dependencyTypePeer {
					found.dependencyType = dependencyTypePeer
				}
			}
		}
		// A link target, or a package npm fetched from git or a path, records the version of its
		// own package.json, and one with none or with one that is not a semantic version is
		// skipped without a count. A registry package with no version, http or https, is counted.
		if (entry.Link || nonRegistry(string(entry.Resolved))) && !versionRe.MatchString(found.version) {
			continue
		}
		if entry.Version == "" {
			gathered.drop()
			continue
		}
		gathered.add(found)
	}
	return workspaces.limit
}

// nonRegistry reports whether a location npm records is one a registry never serves from, such
// as `git+ssh://...`, `github:o/r` or `file:../x`: a scheme other than http and https.
func nonRegistry(location string) bool {
	scheme, _, found := strings.Cut(strings.ToLower(location), ":")
	return found && scheme != "http" && scheme != "https"
}

// maxWorkspaceGlobs bounds the workspace patterns with a wildcard that are matched against each
// link target, those a brace pattern expands into included, the patterns one brace pattern expands
// into, and the groups expanded along one expansion. A pattern without a wildcard is looked up rather than matched, so a project that lists
// each member by path is not bounded by it. A real project lists a few patterns.
const maxWorkspaceGlobs = 64

// maxWorkspaceMatchWork bounds the work of matching one file's paths against its workspace
// patterns: each match of a pattern against a path costs the product of their lengths, which
// bounds both the table globMatch fills and path.Match within a segment. Brace expansion is
// charged the length of each pattern it scans or builds, from the same bound. A real project's
// patterns and paths are short. A file past the bound, or past maxWorkspaceGlobs, has a finding
// that names the bound, and a path not matched is not a workspace member.
const maxWorkspaceMatchWork = 1 << 26

// npmWorkspaces are the workspace patterns the project entry records, as package.json writes them:
// directory paths relative to the project root, with `*`, `?` and `[...]` matching within a path
// segment, `**` matching any number of segments, `{a,b}` expanding to each alternative and `{1..3}`
// to each value, and a leading `!` excluding what it matches. An including pattern that an earlier
// exclusion matches cancels that exclusion, and one that an exclusion left at the end matches is
// removed.
type npmWorkspaces struct {
	exact, excludedExact map[string]bool
	globs, excludedGlobs []string
	// inclusions are the including patterns, each with what it expands into, so an exclusion
	// removes a whole pattern, as @npmcli/map-workspaces does.
	inclusions []npmInclusion
	// exclusions are the excluding patterns, each with what it expands into, and excludedRefs
	// counts the exclusions not cancelled that have each path in excludedExact, so an inclusion
	// cancels a whole exclusion, as @npmcli/map-workspaces does. excludedBy indexes the exclusions
	// by each path they expand into, and globExclusions are those not cancelled that expand into a
	// pattern with a wildcard, at most maxWorkspaceGlobs of them, so a pattern is checked only
	// against the exclusions that can match it.
	exclusions     []npmExclusion
	excludedRefs   map[string]int
	excludedBy     map[string][]int
	globExclusions []int
	// work is the cost of the matches and expansions made so far, and limit is the first bound that
	// kept a pattern out or a match from being made: maxWorkspaceGlobs or maxWorkspaceMatchWork.
	// visited counts the exclusions candidateExclusions yields, cancelled ones included, which the
	// tests read to check that a cancelled exclusion is not revisited.
	work    int64
	limit   int64
	visited int64
}

// npmExclusion is one excluding pattern: the paths and the patterns with a wildcard it expands
// into, and whether an including pattern cancelled it.
type npmExclusion struct {
	exact     map[string]bool
	globs     []string
	cancelled bool
}

// npmInclusion is one including pattern: its text as map-workspaces matches it against an
// exclusion, and the paths and the patterns with a wildcard it expands into.
type npmInclusion struct {
	text         string
	exact, globs []string
}

// over records that the bound limit kept a pattern out or a match from being made.
func (workspaces *npmWorkspaces) over(limit int64) {
	if workspaces.limit == 0 {
		workspaces.limit = limit
	}
}

// npmWorkspacePatterns reads the `workspaces` value of the project entry: an array of patterns,
// or an object with a `packages` array, which npm also accepts. Each element counts as a declared
// name, and a value of another type records none.
func npmWorkspacePatterns(raw []byte, budget *recordBudget) npmWorkspaces {
	workspaces := npmWorkspaces{exact: map[string]bool{}, excludedExact: map[string]bool{}}
	if !jsonNull(raw) && raw[0] == '{' {
		raw = jsonMember(raw, "packages")
	}
	if jsonNull(raw) {
		return workspaces
	}
	jsonElements(raw, func(element []byte) bool {
		// Every element is counted before it is read, and one that is not a string is skipped
		// without decoding.
		if !budget.name() {
			return false
		}
		var pattern string
		if element[0] != '"' || json.Unmarshal(element, &pattern) != nil {
			return true
		}
		// As @npmcli/map-workspaces reads a pattern: an odd number of leading `!` excludes and an
		// even number includes, and a leading `/` or `./` is removed.
		trimmed := strings.TrimLeft(pattern, "!")
		excluded := (len(pattern)-len(trimmed))%2 == 1
		// map-workspaces cancels the earlier exclusions an including pattern matches as a path,
		// before minimatch expands any brace in it or getGlobPattern rewrites a `\`, so
		// `packages/{a,b}` is the path `packages/{a,b}` there, and an exclusion that matches is
		// cancelled whole.
		text := path.Clean(leadingSlashRe.ReplaceAllString(trimmed, ""))
		if !excluded {
			workspaces.cancelExclusions(text)
		}
		// map-workspaces' getGlobPattern turns each `\` of an including pattern into `/`, and its
		// minimatch filter sets windowsPathsNoEscape, so `packages\*` is `packages/*`. An excluding
		// pattern goes to glob's ignore list and minimatch without that option, where `\` escapes
		// the character after it, as it does in path.Match.
		if !excluded {
			trimmed = strings.ReplaceAll(trimmed, `\`, "/")
		}
		pattern = leadingSlashRe.ReplaceAllString(trimmed, "")
		// minimatch, which npm's glob matches with, reads `@(a|b)`, `?(a)`, `+(a)`, `*(a)` and
		// `!(a)` as extglobs, which path.Match does not have, so such a pattern is not read. The
		// leading `!` above is removed first, as @npmcli/map-workspaces removes it, so a pattern
		// that starts with `!(` excludes `(` and what follows as text.
		// minimatch also reads POSIX classes such as `[[:alpha:]]`, which path.Match does not
		// have, so a pattern with `[:` is not read either.
		if extglobRe.MatchString(pattern) || strings.Contains(pattern, "[:") {
			workspaces.over(maxWorkspaceGlobs)
			return true
		}
		room := maxWorkspaceGlobs - len(workspaces.globs) - len(workspaces.excludedGlobs)
		expanded, bound := workspaces.braceExpand(pattern, room)
		if bound != 0 {
			workspaces.over(bound)
			return true
		}
		// minimatch expands braces before it reads extglobs and classes, so `@{(a|b),(c|d)}`
		// expands to two extglobs and `[[{:alpha:,:digit:}]]` to two POSIX classes, and each
		// expansion is checked too. An expansion path.Match refuses even as minimatchClasses
		// writes it is not read either, so it has the same finding rather than matching nothing.
		// Each path segment is checked on its own, as globMatch and minimatch match a segment at
		// a time, so `a\/b`, whose `\` ends its segment, is not read.
		for _, each := range expanded {
			if extglobRe.MatchString(each) || strings.Contains(each, "[:") ||
				!segmentsMatchable(minimatchClasses(each)) {
				workspaces.over(maxWorkspaceGlobs)
				return true
			}
		}
		if excluded {
			workspaces.exclusions = append(workspaces.exclusions, npmExclusion{exact: map[string]bool{}})
		} else {
			workspaces.inclusions = append(workspaces.inclusions, npmInclusion{text: text})
		}
		for _, each := range expanded {
			workspaces.add(path.Clean(each), excluded)
		}
		return true
	})
	workspaces.removeExcludedInclusions()
	return workspaces
}

// segmentsMatchable reports whether path.Match reads each `/`-separated segment of a pattern.
func segmentsMatchable(pattern string) bool {
	for segment := range strings.SplitSeq(pattern, "/") {
		if _, err := path.Match(segment, ""); err != nil {
			return false
		}
	}
	return true
}

// leadingSlashRe is the leading `/` or `./` @npmcli/map-workspaces removes from a pattern.
var leadingSlashRe = regexp.MustCompile(`^\.?/+`)

// extglobRe finds a minimatch extglob: one of `@?+*!` followed by `(`.
var extglobRe = regexp.MustCompile(`[@?+*!]\(`)

// add keeps one pattern, and an excluding one in the last of exclusions.
func (workspaces *npmWorkspaces) add(pattern string, excluded bool) {
	wildcard := strings.ContainsAny(pattern, "*?[")
	if excluded && strings.Contains(pattern, `\`) {
		pattern, wildcard = unescapeExclusion(pattern)
	}
	var exclusion *npmExclusion
	last := len(workspaces.exclusions) - 1
	if excluded {
		exclusion = &workspaces.exclusions[last]
	}
	switch {
	case !wildcard && excluded:
		if !exclusion.exact[pattern] {
			exclusion.exact[pattern] = true
			if workspaces.excludedRefs == nil {
				workspaces.excludedRefs, workspaces.excludedBy = map[string]int{}, map[string][]int{}
			}
			workspaces.excludedRefs[pattern]++
			workspaces.excludedBy[pattern] = append(workspaces.excludedBy[pattern], last)
		}
		workspaces.excludedExact[pattern] = true
	case !wildcard:
		workspaces.exact[pattern] = true
		inclusion := &workspaces.inclusions[len(workspaces.inclusions)-1]
		inclusion.exact = append(inclusion.exact, pattern)
	case len(workspaces.globs)+len(workspaces.excludedGlobs) >= maxWorkspaceGlobs:
		workspaces.over(maxWorkspaceGlobs)
	case excluded:
		if len(exclusion.globs) == 0 {
			workspaces.globExclusions = append(workspaces.globExclusions, last)
		}
		exclusion.globs = append(exclusion.globs, pattern)
		workspaces.excludedGlobs = append(workspaces.excludedGlobs, pattern)
	default:
		workspaces.globs = append(workspaces.globs, pattern)
		inclusion := &workspaces.inclusions[len(workspaces.inclusions)-1]
		inclusion.globs = append(inclusion.globs, pattern)
	}
}

// unescapeExclusion reads an excluding pattern as minimatch does without windowsPathsNoEscape,
// where `\` makes the character after it literal. A pattern with a wildcard that is not escaped is
// returned unchanged, because path.Match reads the escapes the same way, and reports true. Any
// other pattern names one path, which is returned without its escapes, so `packages/a\ b` is
// `packages/a b` and `packages/\*` is `packages/*`.
func unescapeExclusion(pattern string) (string, bool) {
	var literal strings.Builder
	for index := 0; index < len(pattern); index++ {
		switch char := pattern[index]; {
		case char == '\\' && index+1 < len(pattern):
			index++
			literal.WriteByte(pattern[index])
		case char == '*' || char == '?' || char == '[':
			return pattern, true
		default:
			literal.WriteByte(char)
		}
	}
	return literal.String(), false
}

// braceExpand expands the `{a,b}` groups and the `{1..3}`, `{a..c}` and `{1..10..2}` sequences of
// a pattern, as the brace-expansion library minimatch uses for npm does, into at most
// maxWorkspaceGlobs patterns, of which at most room have a wildcard. A pattern without a wildcard
// is looked up rather than matched, so it uses none of room. It returns the bound that refused the
// pattern, maxWorkspaceGlobs or maxWorkspaceMatchWork, or 0.
func (workspaces *npmWorkspaces) braceExpand(pattern string, room int) ([]string, int64) {
	expanded, bound := workspaces.expandBraces(pattern, 0)
	if bound != 0 {
		return nil, bound
	}
	wildcards := 0
	for _, each := range expanded {
		if strings.ContainsAny(each, "*?[") {
			wildcards++
		}
	}
	if wildcards > room {
		return nil, maxWorkspaceGlobs
	}
	return expanded, 0
}

// expandBraces expands the leftmost outermost group of a pattern that has a comma of its own or is
// a sequence, as brace-expansion does from left to right, then the groups in each alternative and
// in the rest of the pattern, so sibling groups inside one group add up rather than multiply. A
// group with neither a comma nor a sequence, such as `{a}`, is text, and so is a brace with no
// match. Every bound is checked before what it bounds is built: each scan and each pattern built is
// charged its length to the work of matching, each result list has at most maxWorkspaceGlobs
// patterns, and each level expands one more group, so a pattern with more than maxWorkspaceGlobs
// groups along one expansion is refused, which bounds the recursion.
func (workspaces *npmWorkspaces) expandBraces(pattern string, depth int) ([]string, int64) {
	if depth > maxWorkspaceGlobs {
		return nil, maxWorkspaceGlobs
	}
	if !workspaces.charge(int64(len(pattern))) {
		return nil, maxWorkspaceMatchWork
	}
	start, end, values, bound := braceGroup(pattern)
	switch {
	case bound != 0:
		return nil, bound
	case start < 0:
		return []string{pattern}, 0
	}
	rest, bound := workspaces.expandBraces(pattern[end+1:], depth+1)
	if bound != 0 {
		return nil, bound
	}
	var expanded []string
	for _, value := range values {
		inner, bound := workspaces.expandBraces(value, depth+1)
		if bound != 0 {
			return nil, bound
		}
		for _, each := range inner {
			for _, tail := range rest {
				if len(expanded) >= maxWorkspaceGlobs {
					return nil, maxWorkspaceGlobs
				}
				if !workspaces.charge(int64(start + len(each) + len(tail))) {
					return nil, maxWorkspaceMatchWork
				}
				expanded = append(expanded, pattern[:start]+each+tail)
			}
		}
	}
	return expanded, 0
}

// The sequences brace-expansion expands: integers, or single letters, with an optional step.
var (
	numericSequenceRe = regexp.MustCompile(`^-?\d+\.\.-?\d+(?:\.\.-?\d+)?$`)
	alphaSequenceRe   = regexp.MustCompile(`^[a-zA-Z]\.\.[a-zA-Z](?:\.\.-?\d+)?$`)
	// paddedRe is an integer with a leading zero, which pads every value of its sequence.
	paddedRe = regexp.MustCompile(`^-?0\d`)
)

// maxSequenceBody is longer than any sequence body brace-expansion reads, two 32-bit integers and
// a step, so a longer body is not matched against the sequence patterns.
const maxSequenceBody = 40

// braceGroup returns the leftmost outermost group of a pattern that expands, one with a comma of
// its own or a sequence: the index of its `{` and of its `}`, and its alternatives or values.
// start is -1 when there is none. One pass finds it, keeping the open braces on a stack of at most
// maxWorkspaceGlobs, and a pattern with more open at once, matched or not, returns
// maxWorkspaceGlobs as its bound, as does a group of more alternatives or values, because each one
// expands to at least one pattern. Every brace inside a matched group is matched inside it, so the
// group's own commas are those outside any group nested in it. brace-expansion keeps a matched
// group right after a `$` as text, with every group inside it (expand_ in brace-expansion 5.0.x,
// which minimatch 10 uses), so such a group is not one that expands, and one inside it is dropped
// when it closes; a group that opens after it and closes after it encloses it.
func braceGroup(pattern string) (start, end int, values []string, bound int64) {
	// Each open group is its index times four, plus one once it has a comma of its own, plus two
	// when it follows a `$`.
	var stack [maxWorkspaceGlobs]int
	depth, start, end, comma := 0, -1, -1, false
	for index := 0; index < len(pattern); index++ {
		switch {
		case pattern[index] == '\\':
			// A backslash, which only an excluding pattern still has, escapes the character after
			// it, as brace-expansion reads `\{`, `\}` and `\,`.
			index++
		case pattern[index] == '{':
			if depth == len(stack) {
				return -1, -1, nil, maxWorkspaceGlobs
			}
			stack[depth] = index * 4
			if index > 0 && pattern[index-1] == '$' {
				stack[depth] |= 2
			}
			depth++
		case pattern[index] == ',' && depth > 0:
			stack[depth-1] |= 1
		case pattern[index] == '}' && depth > 0:
			depth--
			open, body := stack[depth]/4, pattern[stack[depth]/4+1:index]
			if stack[depth]&2 != 0 {
				if start > open {
					start, end = -1, -1
				}
				continue
			}
			sequence := stack[depth]&1 == 0 && len(body) <= maxSequenceBody &&
				(numericSequenceRe.MatchString(body) || alphaSequenceRe.MatchString(body))
			if (stack[depth]&1 == 1 || sequence) && (start < 0 || open < start) {
				start, end, comma = open, index, !sequence
			}
		}
	}
	if start < 0 {
		return -1, -1, nil, 0
	}
	body := pattern[start+1 : end]
	if !comma {
		values, ok := braceSequence(body, maxWorkspaceGlobs)
		if !ok {
			return -1, -1, nil, maxWorkspaceGlobs
		}
		return start, end, values, 0
	}
	// The body's own commas split it, counted as each is found, so a group of more alternatives
	// than are kept is refused before the slice grows past them.
	nested, from := 0, 0
	for index := 0; index < len(body); index++ {
		switch body[index] {
		case '\\':
			index++
		case '{':
			nested++
		case '}':
			nested--
		case ',':
			if nested > 0 {
				continue
			}
			if len(values)+1 >= maxWorkspaceGlobs {
				return -1, -1, nil, maxWorkspaceGlobs
			}
			values = append(values, body[from:index])
			from = index + 1
		}
	}
	return start, end, append(values, body[from:]), 0
}

// braceSequence returns the values of a sequence body, such as `1..10..2` or `a..e`, as
// brace-expansion writes them: a step of 0 is 1, the sequence counts down when its end is below
// its start, an integer with a leading zero pads every value to the wider endpoint, and a
// backslash between `Z` and `a` is empty. It reports false when there are more than room values,
// or an endpoint or step is outside 32 bits.
func braceSequence(body string, room int) ([]string, bool) {
	parts := strings.Split(body, "..")
	alpha := alphaSequenceRe.MatchString(body)
	endpoint := func(part string) (int64, error) {
		if alpha {
			return int64(part[0]), nil
		}
		return strconv.ParseInt(part, 10, 32)
	}
	from, fromErr := endpoint(parts[0])
	to, toErr := endpoint(parts[1])
	step := int64(1)
	if len(parts) == 3 {
		parsed, err := strconv.ParseInt(parts[2], 10, 32)
		if err != nil {
			return nil, false
		}
		step = max(parsed, -parsed, 1)
	}
	if fromErr != nil || toErr != nil || max(to-from, from-to)/step+1 > int64(room) {
		return nil, false
	}
	if to < from {
		step = -step
	}
	width, padded := max(len(parts[0]), len(parts[1])), false
	for _, part := range parts {
		padded = padded || paddedRe.MatchString(part)
	}
	var values []string
	for value := from; (step > 0 && value <= to) || (step < 0 && value >= to); value += step {
		switch {
		case alpha && value == '\\':
			values = append(values, "")
		case alpha:
			values = append(values, string(rune(value)))
		case padded && width > len(strconv.FormatInt(value, 10)) && value < 0:
			digits := strconv.FormatInt(-value, 10)
			values = append(values, "-"+strings.Repeat("0", width-len(digits)-1)+digits)
		case padded && width > len(strconv.FormatInt(value, 10)):
			digits := strconv.FormatInt(value, 10)
			values = append(values, strings.Repeat("0", width-len(digits))+digits)
		default:
			values = append(values, strconv.FormatInt(value, 10))
		}
	}
	return values, true
}

// cancelExclusions removes each excluding pattern read so far that matches an including pattern
// as a path, whole, with every path and pattern it expands into, as map-workspaces' minimatch call
// matches the including pattern against the excluding one. Only the exclusions that expand into
// the pattern as a path, or into a pattern with a wildcard, are checked, each charged to the
// match-work cap, and once the cap is spent the rest are kept unchecked, so they still apply.
func (workspaces *npmWorkspaces) cancelExclusions(pattern string) {
	cancelled, spent := false, false
	for index := range workspaces.candidateExclusions(pattern) {
		exclusion := &workspaces.exclusions[index]
		if exclusion.cancelled {
			continue
		}
		matched, unchecked := workspaces.exclusionMatches(*exclusion, pattern)
		if unchecked {
			spent = true
			break
		}
		if !matched {
			continue
		}
		exclusion.cancelled, cancelled = true, true
		for each := range exclusion.exact {
			if workspaces.excludedRefs[each]--; workspaces.excludedRefs[each] == 0 {
				delete(workspaces.excludedRefs, each)
				delete(workspaces.excludedExact, each)
			}
		}
	}
	// Every exclusion indexed by the pattern is cancelled, unless the cap stopped the checks.
	if !spent {
		delete(workspaces.excludedBy, pattern)
	}
	// The exclusions left keep their order, and a cancelled one leaves globExclusions, so later
	// patterns do not visit it.
	if cancelled {
		workspaces.excludedGlobs = workspaces.excludedGlobs[:0]
		active := workspaces.globExclusions[:0]
		for _, index := range workspaces.globExclusions {
			if exclusion := workspaces.exclusions[index]; !exclusion.cancelled {
				active = append(active, index)
				workspaces.excludedGlobs = append(workspaces.excludedGlobs, exclusion.globs...)
			}
		}
		workspaces.globExclusions = active
	}
}

// candidateExclusions are the exclusions that can match a pattern as a path: those that expand
// into that path, and those that expand into a pattern with a wildcard. An exclusion can be in both.
// It is an iterator that a for loop ranges over, so the indexes are read where they are kept,
// with no copy, and a loop that stops early reads no more of them.
func (workspaces *npmWorkspaces) candidateExclusions(pattern string) iter.Seq[int] {
	return func(yield func(int) bool) {
		for _, indexes := range [2][]int{workspaces.excludedBy[pattern], workspaces.globExclusions} {
			for _, index := range indexes {
				workspaces.visited++
				if !yield(index) {
					return
				}
			}
		}
	}
}

// removeExcludedInclusions removes each including pattern that an exclusion left after every
// pattern is read matches as a path, whole, with every path and pattern it expands into, as
// map-workspaces' appendNegatedPatterns removes it with minimatch.match before glob reads the
// patterns, so `!packages/\*`, which excludes only a directory named `*`, also removes the pattern
// `packages/*` and every member it names. Each check is charged to the match-work cap, and a
// pattern the cap leaves unchecked is removed, so a path it names is not a member, as a path the
// cap leaves unmatched is not.
func (workspaces *npmWorkspaces) removeExcludedInclusions() {
	if len(workspaces.excludedRefs) == 0 && len(workspaces.excludedGlobs) == 0 {
		return
	}
	kept, removed := workspaces.inclusions[:0], false
	for _, inclusion := range workspaces.inclusions {
		excluded := false
		for index := range workspaces.candidateExclusions(inclusion.text) {
			exclusion := workspaces.exclusions[index]
			if exclusion.cancelled {
				continue
			}
			matched, unchecked := workspaces.exclusionMatches(exclusion, inclusion.text)
			if matched || unchecked {
				excluded = true
				break
			}
		}
		if excluded {
			removed = true
			continue
		}
		kept = append(kept, inclusion)
	}
	workspaces.inclusions = kept
	if !removed {
		return
	}
	workspaces.exact, workspaces.globs = map[string]bool{}, nil
	for _, inclusion := range kept {
		for _, each := range inclusion.exact {
			workspaces.exact[each] = true
		}
		workspaces.globs = append(workspaces.globs, inclusion.globs...)
	}
}

// exclusionMatches reports whether an exclusion matches a pattern as a path, and whether the
// match-work cap left the match unchecked.
func (workspaces *npmWorkspaces) exclusionMatches(exclusion npmExclusion,
	pattern string) (matched, unchecked bool) {
	if !workspaces.charge(1) {
		return false, true
	}
	if exclusion.exact[pattern] {
		return true, false
	}
	for _, glob := range exclusion.globs {
		if matched, unchecked = workspaces.matchGlob(glob, pattern); matched || unchecked {
			return matched, unchecked
		}
	}
	return false, false
}

// match reports whether a path relative to the project is a workspace member: matched by a pattern
// and by no excluding one. A path whose patterns the cost cap left unchecked, an excluding one
// included, is not a member, as a path the cap left unmatched is not.
func (workspaces *npmWorkspaces) match(target string) bool {
	target = path.Clean(strings.TrimPrefix(target, "./"))
	refused := false
	matches := func(exact map[string]bool, globs []string) bool {
		if exact[target] {
			return true
		}
		for _, glob := range globs {
			matched, unchecked := workspaces.matchGlob(glob, target)
			if unchecked {
				refused = true
				return false
			}
			if matched {
				return true
			}
		}
		return false
	}
	return matches(workspaces.exact, workspaces.globs) &&
		!matches(workspaces.excludedExact, workspaces.excludedGlobs) && !refused
}

// matchGlob is globMatch within maxWorkspaceMatchWork. A match that would pass the bound is not
// made, and it reports unchecked.
func (workspaces *npmWorkspaces) matchGlob(glob, target string) (matched, unchecked bool) {
	if !workspaces.charge(int64(len(glob)+1) * int64(len(target)+2)) {
		return false, true
	}
	return globMatch(glob, target), false
}

// charge adds cost to the work of matching and reports true, or reports false when that would
// pass maxWorkspaceMatchWork.
func (workspaces *npmWorkspaces) charge(cost int64) bool {
	if workspaces.work+cost > maxWorkspaceMatchWork {
		workspaces.over(maxWorkspaceMatchWork)
		return false
	}
	workspaces.work += cost
	return true
}

// globMatch matches a slash-separated path against a pattern segment by segment with path.Match,
// where a `**` segment matches any number of segments. It fills a table of which pattern suffix
// matches which path suffix, one row at a time in two rows it reuses, so a pattern of many `**`
// segments stays linear in each. As minimatch matches without its dot option, which
// @npmcli/map-workspaces does not set, a path segment that starts with `.` is matched only by a
// pattern segment that starts with `.`, so neither a wildcard nor `**` reaches a dot directory.
func globMatch(pattern, target string) bool {
	pattern = minimatchClasses(pattern)
	patternParts, targetParts := strings.Split(pattern, "/"), strings.Split(target, "/")
	// next[j] is whether the pattern from the following segment on matches targetParts[j:], and
	// current the same from this segment on. They change places after each segment.
	next, current := make([]bool, len(targetParts)+1), make([]bool, len(targetParts)+1)
	next[len(targetParts)] = true
	for index := len(patternParts) - 1; index >= 0; index-- {
		for position := len(targetParts); position >= 0; position-- {
			hidden := position < len(targetParts) && strings.HasPrefix(targetParts[position], ".")
			if patternParts[index] == "**" {
				current[position] = next[position] ||
					(position < len(targetParts) && !hidden && current[position+1])
				continue
			}
			current[position] = false
			if position < len(targetParts) && (!hidden || strings.HasPrefix(patternParts[index], ".")) {
				matched, err := path.Match(patternParts[index], targetParts[position])
				current[position] = err == nil && matched && next[position+1]
			}
		}
		next, current = current, next
	}
	return next[0]
}

// minimatchClasses writes minimatch's character classes for path.Match: a class that starts with
// `!`, which minimatch negates as it does one that starts with `^`, starts with `^`, and a `]`
// first in a class, after any `!` or `^`, which minimatch reads as a character of the class and
// path.Match refuses, is escaped. A `[` that no `]` closes in its segment, which minimatch reads as
// a character and path.Match refuses, is escaped too (classEnd in minimatch's index.ts at
// v11.0.12). A `-` in a class that does not join two characters into a range, first, last or after
// a range, as in `[a-z0-9-]`, which minimatch reads as a character and path.Match refuses, is
// escaped, as is a `-` at either end of a range. A backslash escapes the next character in both.
func minimatchClasses(pattern string) string {
	if !strings.Contains(pattern, "[") {
		return pattern
	}
	var rewritten strings.Builder
	inClass, first := false, false
	// A `[` before unclosedUntil follows one that does not close in the same segment, so it does
	// not close either, and the segment is scanned once.
	unclosedUntil := 0
	for index := 0; index < len(pattern); index++ {
		char := pattern[index]
		switch {
		case inClass && (char != ']' || first):
			// A class character, or a range of two, each one character or a backslash and the
			// character after it. A `]` first in a class is a character, and can start a range,
			// as in `[]-z]` (parseClass in minimatch's brace-expressions.ts).
			low := classToken(pattern, index)
			index += len(low)
			if index+1 < len(pattern) && pattern[index] == '-' && pattern[index+1] != ']' {
				high := classToken(pattern, index+1)
				rewritten.WriteString(classLiteral(low) + "-" + classLiteral(high))
				index += 1 + len(high)
			} else {
				rewritten.WriteString(classLiteral(low))
			}
			index--
		case char == '\\' && index+1 < len(pattern):
			rewritten.WriteString(pattern[index : index+2])
			index++
		case !inClass && char == '[' && index < unclosedUntil:
			rewritten.WriteString(`\[`)
		case !inClass && char == '[' && !classCloses(pattern[index:]):
			unclosedUntil = len(pattern)
			if end := strings.IndexByte(pattern[index:], '/'); end >= 0 {
				unclosedUntil = index + end
			}
			rewritten.WriteString(`\[`)
		case !inClass && char == '[':
			rewritten.WriteByte('[')
			inClass, first = true, true
			if index+1 < len(pattern) && (pattern[index+1] == '!' || pattern[index+1] == '^') {
				rewritten.WriteByte('^')
				index++
			}
			continue
		case inClass && char == ']':
			rewritten.WriteByte(']')
			inClass = false
		default:
			rewritten.WriteByte(char)
		}
		first = false
	}
	return rewritten.String()
}

// classToken returns the class character at index: a backslash and the character after it, or one
// byte.
func classToken(pattern string, index int) string {
	if pattern[index] == '\\' && index+1 < len(pattern) {
		return pattern[index : index+2]
	}
	return pattern[index : index+1]
}

// classLiteral writes a class character for path.Match, escaping a `-` or a `]`.
func classLiteral(token string) string {
	if token == "-" || token == "]" {
		return `\` + token
	}
	return token
}

// classCloses reports whether the class that opens at the start of text closes before the end of
// its path segment: a `]` after the first character of the class, which follows any `!` or `^`,
// with a backslash escaping the character after it other than a `/`, as minimatch's classEnd
// finds it in a pattern it has split into segments.
func classCloses(text string) bool {
	index := 1
	if index < len(text) && (text[index] == '!' || text[index] == '^') {
		index++
	}
	for start := index; index < len(text) && text[index] != '/'; index++ {
		switch {
		case text[index] == ']' && index > start:
			return true
		case text[index] == '\\' && index+1 < len(text) && text[index+1] != '/':
			index++
		}
	}
	return false
}

// packageNameAt returns the package name npm reads from the path below a node_modules directory:
// the last directory, with the one above it when that is a scope (nameFromFolder in
// @npmcli/name-from-folder, which #loadNode in load-virtual.js at v12.2.3 and v11.6.4 names an entry
// with no `name` by). The path has more directories than the name when a `file:` dependency is a
// directory inside an installed package, such as `foo/lib/sub`.
func packageNameAt(tail string) string {
	slash := strings.LastIndexByte(tail, '/')
	if slash < 0 {
		return tail
	}
	if scope := strings.LastIndexByte(tail[:slash], '/') + 1; tail[scope] == '@' {
		return tail[scope:]
	}
	return tail[slash+1:]
}

// npmDependencyType maps npm's flags to a dependency type.
func npmDependencyType(dev, optional, peer bool) string {
	switch {
	case dev:
		return dependencyTypeDev
	case optional:
		return dependencyTypeOptional
	case peer:
		return dependencyTypePeer
	}
	return dependencyTypeProd
}

// declaredDependencyType picks the dependency type of a package named in several of a project's
// dependency maps.
func declaredDependencyType(current, found string) string {
	if dependencyTypeRank[found] > dependencyTypeRank[current] {
		return found
	}
	return current
}

// npmDependenciesV1 lists a version 1 `dependencies` tree. The tree nests a package under the
// one that needs a different version of it, so the walk is explicit rather than recursive, bounded
// in depth, and stops at maxRecordsPerFile records. Version 1 does not say what the project
// declares: the top level also has indirect packages npm installed there, so no relationship is
// reported, and it records no install-script mark. An aliased dependency is keyed by its alias,
// with the version `npm:<real name>@<version>`, so its row has the package it installs.
func npmDependenciesV1(gathered *collector, top []byte, budget *recordBudget) {
	type level struct {
		dependencies []byte
		depth        int
	}
	stack := []level{{dependencies: top}}
	for len(stack) > 0 && !budget.recordsSpent {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		// arborist walks a level's `dependencies` only when JavaScript reads it as true
		// (`if (lock.dependencies)` in Shrinkwrap's #loadAll at v12.2.3 and v11.6.4).
		if jsonFalsy(current.dependencies) {
			continue
		}
		// npm's JSON reader keeps the last value of a repeated key, so of a name a level repeats
		// only the last entry is read. The first maxRecordsPerFile members are indexed, and a
		// member after them, whose name can repeat one already read, stops the read and truncates
		// the file, as the record cap does.
		// A name with an unpaired surrogate escape, which jsonKey refuses, is a name of its own to
		// JSON.parse, so it is counted as an entry that does not decode, and no other name is
		// taken for it.
		last, position := make(map[string]int), 0
		jsonEachMember(current.dependencies, func(_ []byte, name string, nameRead bool, _ []byte) bool {
			if nameRead {
				last[name] = position
			}
			position++
			return position < maxRecordsPerFile
		})
		position = 0
		jsonEachMember(current.dependencies, func(_ []byte, name string, nameRead bool, raw []byte) bool {
			position++
			if position > maxRecordsPerFile {
				budget.recordsSpent = true
				return false
			}
			if index, indexed := last[name]; nameRead && indexed && index != position-1 {
				return true
			}
			if !budget.record() {
				return false
			}
			entry, children, versionUnread, ok := npmEntryV1(raw)
			if !nameRead || !ok {
				gathered.drop()
				return true
			}
			// A registry entry with no version is counted, and so is one whose version npm copied
			// from a package.json as a value that is not a string. The children of both are still
			// read.
			missing := versionUnread || entry.Version == "" && !nonRegistry(string(entry.Resolved))
			if missing {
				gathered.drop()
			}
			// A git, tarball or path dependency records where it comes from as its version, and
			// no semantic version, so it is skipped without a count. Its children are still read.
			// Version 1 writes a tarball dependency's URL as its version too. A dependency whose
			// resolved location is not a registry's and whose version is not a semantic version,
			// or is missing, is skipped the same way.
			skip := strings.Contains(entry.Version, ":") && !strings.HasPrefix(entry.Version, "npm:")
			installed, version := name, entry.Version
			if after, aliased := strings.CutPrefix(version, "npm:"); aliased {
				if realPackage, realVersion, ok := splitDescriptor(after); ok {
					installed, version = realPackage, realVersion
				}
			}
			skip = skip || missing ||
				(nonRegistry(string(entry.Resolved)) && !versionRe.MatchString(version))
			// npm 7 and later write the flags of version 2 and 3 on a version 1 entry as well
			// (buildLegacyLockfile in arborist's shrinkwrap.js), and they mean the same.
			dependencyType := npmDependencyType(entry.Dev, entry.Optional || entry.DevOptional,
				entry.Peer)
			if !skip {
				gathered.add(candidate{name: installed, version: version, resolved: string(entry.Resolved),
					integrity: entry.Integrity, integrityUnread: entry.integrityUnread,
					locationUnread: entry.resolvedUnread, dependencyType: dependencyType})
			}
			if jsonFalsy(children) {
				return true
			}
			if current.depth+1 > maxNestingDepth {
				jsonEachMember(children, func([]byte, string, bool, []byte) bool {
					if !budget.record() {
						return false
					}
					gathered.drop()
					return true
				})
				return !budget.recordsSpent
			}
			stack = append(stack, level{dependencies: children, depth: current.depth + 1})
			return true
		})
	}
}

// npmEntryV1 decodes one version 1 entry from the members npmEntryMembers returns, and returns
// its raw children. It reports false for an entry that is not an object or has a member of a type
// npm does not write. npm 7 and later copy an installed package's version from its package.json
// when JavaScript reads it as true (`lock.version = node.version` in #buildLegacyLockfile in
// arborist's shrinkwrap.js at v12.2.3 and v11.6.4), so a version that is not a string is taken
// and not read: Version is left empty and versionUnread is set. A `resolved` or `integrity` that
// is not a string, which npm 7 to 10 copy as for `packages`, is taken the same way.
func npmEntryV1(raw []byte) (entry npmDependencyV1, children []byte, versionUnread, ok bool) {
	all, isObject := npmEntryMembers(raw)
	members := all.raw
	children = members[npmMemberDependencies]
	ok = isObject && (jsonFalsy(children) || children[0] == '{') &&
		npmCopiedString(members[npmMemberVersion], &entry.Version, true, &versionUnread) &&
		npmCopiedLocation(members[npmMemberResolved], &entry.Resolved, &entry.resolvedUnread) &&
		npmCopiedString(members[npmMemberIntegrity], &entry.Integrity, true, &entry.integrityUnread) &&
		npmBool(members[npmMemberDev], &entry.Dev) &&
		npmBool(members[npmMemberOptional], &entry.Optional) &&
		npmBool(members[npmMemberDevOptional], &entry.DevOptional) &&
		npmBool(members[npmMemberPeer], &entry.Peer)
	return entry, children, versionUnread, ok
}
