package js_packages

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// pnpmEntry is one `packages:` entry as the line scanner read it.
type pnpmEntry struct {
	key      string
	name     string
	version  string
	dev      bool
	optional bool
	// maybeOptional is an `optional` field pnpm reads as true by JavaScript truthiness, anything
	// but a false or null value (`!!pkgSnapshot.optional` in lockfileToDepGraph).
	maybeOptional bool
	// fieldOpen reports that the entry's last field at four spaces had no value on its line, so
	// lines deeper than four spaces are that field's.
	fieldOpen bool
	// flagOpen reports that the open field is a flag the table reports, `dev`, `requiresBuild` or
	// `patched`, so a deeper line makes it a collection, which pnpm reads as true.
	flagOpen bool
	// optionalOpen reports that the open field is `optional`, and optionalLine is the line of an
	// `optional` that is not a YAML boolean or null, or of a line making an empty one a collection,
	// which pnpm reads as true, or 0.
	optionalOpen bool
	optionalLine int
	// requiresBuild is pnpm's mark, before lockfile version 9.0, of a package with an install
	// script, written only when true.
	requiresBuild bool
	// patched is pnpm's `patched: true`, which pnpm 7 and 8 write on a patched package's entry
	// (toLockfileDependency in updateLockfile.ts at v7.33.7 and v8.15.9). pnpm 9 leaves it out of
	// its 9.0 `packages:` entries (convertToLockfileFile in lockfileFormatConverters.ts at v9.15.9).
	patched    bool
	resolution map[string]string
	// resolutionStarted is set once a key of a block resolution is read, so a scalar or a
	// sequence on the first line under `resolution:` is told from a later line.
	resolutionStarted bool
	// resolutionLine is the line of a `resolution:` key with no value on its line, which opens a
	// block resolution.
	resolutionLine int
	// variantsLine is the line of the `variants:` key of a block resolution whose type is
	// variations, whose lines pnpmVariantLine reads, -1 once it has read the first, and 0 past the last.
	// variantAt is the block of the variant the next line can be in, and variantOpen is set while
	// that block has no line. variantLine is the line the variant starts at, variantKeys which of
	// its two keys it has, and variantIntegrity is set when a variant's resolution records an
	// integrity.
	variantsLine     int
	variantAt        pnpmVariantBlock
	variantOpen      bool
	variantLine      int
	variantKeys      pnpmVariantBlock
	variantIntegrity bool
	// valueUnmodeled marks the line just read as one js-yaml reads but in a form pnpm does not
	// write and the scanner does not read: a resolution that is a scalar or a sequence, a flag
	// that is no YAML boolean or null, a scalar as the entry's whole value, or a first line under
	// the entry's key at another column than four. The scan reads
	// on, so a later line js-yaml refuses still makes the file malformed, and otherwise the file is
	// js_lockfile_form_unmodeled at the first such line.
	valueUnmodeled bool
	// started is set once a line of the entry's value is read, so a scalar there is its first.
	started bool
	// opaque is set once the entry's value is in a form the scanner does not read, a scalar or a
	// first line at another column than four, after which no line of the entry is read as a field.
	opaque bool
	// empty marks an entry whose value is `{}`, with no resolution, which is counted and not listed.
	empty bool
	// setup marks an entry of the document pnpm 11 writes before the lockfile, and setupType is
	// config or package_manager for one that document's importer declares or that a declared one
	// depends on.
	setup     bool
	setupType string
}

// pnpmEntryFields are the fields of a `packages:` entry the scanner reads.
var pnpmEntryFields = map[string]bool{"resolution": true, "dev": true, "optional": true,
	"requiresBuild": true, "name": true, "version": true, "patched": true}

// pnpmMappingKeys are the keys read in one YAML flow mapping. js-yaml and pnpm's Rust reader both
// refuse a file that repeats a key in any mapping (ERR_PNPM_BROKEN_LOCKFILE), so flowMap refuses
// a repeated key, as pnpmKeyStack does in a block mapping.
type pnpmMappingKeys map[string]bool

// pnpmKeyHeld returns the form a mapping key is held in: the key, or for a key longer than a
// package name can be or one with a NUL byte, which an escape such as `\0` decodes to, its digest
// after a NUL byte, so a long key costs the same as a short one and does not keep its line in
// memory, and no key held as itself starts with the byte that marks a digest.
func pnpmKeyHeld(key string) string {
	if len(key) > maxNameLen || strings.IndexByte(key, 0) >= 0 {
		return "\x00" + locationIdentity(key)
	}
	return key
}

// repeated reports whether key is already in keys, and adds it, as pnpmKeyHeld holds it.
func (keys pnpmMappingKeys) repeated(key string, budget *recordBudget) bool {
	return keys.holds(pnpmKeyHeld(key), budget)
}

// holds reports whether a key in its held form is already in keys, and adds it. Past
// maxRecordsPerFile keys none is added and the declared names are spent, so the result is
// truncated and the set's size does not grow with the file.
func (keys pnpmMappingKeys) holds(key string, budget *recordBudget) bool {
	if keys[key] {
		return true
	}
	if len(keys) >= maxRecordsPerFile {
		budget.namesSpent = true
		return false
	}
	keys[key] = true
	return false
}

// pnpmFlowKeys is the key set flowMap checks one flow mapping's keys against, reused for every
// mapping in a file. Each mapping starts by deleting the keys the one before it added, so
// checking a mapping on every line allocates nothing once the set has grown to the largest
// mapping's size, which pnpmMappingKeys caps, and emptying it costs what filling it did.
type pnpmFlowKeys struct {
	keys  pnpmMappingKeys
	added []string
}

// reset empties the set of the keys the last mapping added.
func (flow *pnpmFlowKeys) reset() {
	if flow.keys == nil {
		flow.keys = pnpmMappingKeys{}
	}
	for _, key := range flow.added {
		delete(flow.keys, key)
	}
	flow.added = flow.added[:0]
}

// repeated is pnpmMappingKeys.repeated, and keeps each key it adds so reset can delete it.
func (flow *pnpmFlowKeys) repeated(key string, budget *recordBudget) bool {
	key = pnpmKeyHeld(key)
	before := len(flow.keys)
	if flow.keys.holds(key, budget) {
		return true
	}
	if len(flow.keys) > before {
		flow.added = append(flow.added, key)
	}
	return false
}

// pnpmKeyLevel is one open block mapping: the column of its keys and where they start in the
// stack's held keys.
type pnpmKeyLevel struct {
	column, start int
}

// pnpmHeldKey is a key held in an open mapping, a key longer than a package name kept as its
// digest, as pnpmMappingKeys keeps one, and where the same key is held in a mapping further out,
// or -1.
type pnpmHeldKey struct {
	key      string
	previous int32
}

// pnpmHeldChunk is how many held keys one block of a pnpmKeyStack's list holds.
const pnpmHeldChunk = 1024

// pnpmKeyStack follows the block mappings open at a line by their columns, so a key repeated in
// any of them is seen, as js-yaml refuses one in any mapping (storeMappingPair at 4.1.0). The
// first live entries of chunks list the keys of the open mappings in order, and latest gives
// where each key was last held, which is in the innermost open mapping that holds it, so the key
// repeats one in the innermost mapping when that is at or past the mapping's start. A mapping
// gives its keys back when a line at a lower column closes it, one by one, which costs what
// storing them did, so a file that opens a mapping on each line allocates no set per mapping. The
// list grows by blocks, which are kept for reuse, so its growth allocates no more than it holds
// at its fullest.
type pnpmKeyStack struct {
	levels []pnpmKeyLevel
	chunks [][]pnpmHeldKey
	live   int
	latest map[string]int32
}

// held returns the entry at index in the list.
func (stack *pnpmKeyStack) held(index int) *pnpmHeldKey {
	return &stack.chunks[index/pnpmHeldChunk][index%pnpmHeldChunk]
}

// pop closes the innermost open mapping and gives back its keys.
func (stack *pnpmKeyStack) pop() {
	start := stack.levels[len(stack.levels)-1].start
	for ; stack.live > start; stack.live-- {
		held := stack.held(stack.live - 1)
		if held.previous < 0 {
			delete(stack.latest, held.key)
		} else {
			stack.latest[held.key] = held.previous
		}
		*held = pnpmHeldKey{}
	}
	stack.levels = stack.levels[:len(stack.levels)-1]
}

// close closes every mapping deeper than column, as js-yaml ends a block collection at a line
// at a lower column, a sequence item's dash included, whether or not the line holds a key
// (readBlockMapping and readBlockSequence at 4.1.0). A mapping at column stays open, as an
// indentless sequence at a mapping's own column is one of its values.
func (stack *pnpmKeyStack) close(column int) {
	for len(stack.levels) > 0 && stack.levels[len(stack.levels)-1].column > column {
		stack.pop()
	}
}

// key reads a key at column, which starts a mapping there when fresh, as after a dash or an
// explicit value's `:`, and closes every mapping deeper than it. It reports whether the key
// repeats one in its mapping. Past maxRecordsPerFile keys held it keeps no more and spends the
// declared names, so the result is truncated and the stack's size does not grow with the file.
func (stack *pnpmKeyStack) key(key string, column int, fresh bool, budget *recordBudget) bool {
	for len(stack.levels) > 0 {
		top := stack.levels[len(stack.levels)-1]
		if top.column < column || top.column == column && !fresh {
			break
		}
		stack.pop()
	}
	if count := len(stack.levels); count == 0 || stack.levels[count-1].column != column {
		stack.levels = append(stack.levels, pnpmKeyLevel{column: column, start: stack.live})
	}
	key = pnpmKeyHeld(key)
	previous, found := stack.latest[key]
	if found && int(previous) >= stack.levels[len(stack.levels)-1].start {
		return true
	}
	if stack.live >= maxRecordsPerFile {
		budget.namesSpent = true
		return false
	}
	if !found {
		previous = -1
	}
	if stack.latest == nil {
		stack.latest = map[string]int32{}
	}
	if stack.live == len(stack.chunks)*pnpmHeldChunk {
		stack.chunks = append(stack.chunks, make([]pnpmHeldKey, pnpmHeldChunk))
	}
	stack.latest[key] = int32(stack.live)
	*stack.held(stack.live) = pnpmHeldKey{key: key, previous: previous}
	stack.live++
	return false
}

// reset closes every open mapping, as a document marker ends a document's mappings, and keeps
// the set for the next document.
func (stack *pnpmKeyStack) reset() {
	for len(stack.levels) > 0 {
		stack.pop()
	}
}

// pnpmDependencyTypes are the importer and top-level dependency maps that declare a project's own
// dependencies, with the dependency type each gives.
var pnpmDependencyTypes = map[string]string{
	"dependencies:": dependencyTypeProd, "devDependencies:": dependencyTypeDev,
	"optionalDependencies:": dependencyTypeOptional,
}

// pnpmSetupDependencyTypes are the root importer's maps in the document pnpm 11 writes before
// the lockfile: the configDependencies pnpm-workspace.yaml declares, and the pnpm version the
// project pins in package.json, `pnpm` and, for a version that has it, `@pnpm/exe`
// (EnvImporterSnapshot and resolvePackageManagerIntegrities.ts at pnpm v11.29.0).
var pnpmSetupDependencyTypes = map[string]string{
	"configDependencies:":         dependencyTypeConfig,
	"packageManagerDependencies:": dependencyTypePackageManager,
}

// pnpmDeclared is how the importers declare one package version: the broadest dependency type
// given, and whether the root importer declares it or only a workspace member does.
type pnpmDeclared struct {
	dependencyType, relationship string
}

// pnpmDeclarations are one YAML document's declarations, by name and version and by key, and for
// the setup document its lockfileVersion and that version's major number.
type pnpmDeclarations struct {
	directs, byKey map[string]pnpmDeclared
	declared       string
	major          int
}

// supportedPnpmVersions are the lockfileVersion values pnpm's releases write, each read with the
// layout below: 5 from pnpm 3.0 to 3.4, 5.1 from pnpm 3.5 to 5.9, 5.2 from pnpm 5.10 and later 5,
// 5.3 from pnpm 6, 5.4 from pnpm 7, 6.0 from pnpm 8 and from pnpm 7 with use-lockfile-v6, 6.1 from
// pnpm 8.6.0 and 8.6.1 and from 7.33.0 with use-lockfile-v6, and 9.0 from pnpm 9 and later
// (LOCKFILE_VERSION in packages/constants at each release tag, and LockfileFormat in
// crates/lockfile at v12.28.0). Any other value, such as the 7.0 of pnpm 9's prereleases, the
// 5.4-inlineSpecifiers of pnpm 7's use-inline-specifiers-lockfile-format or the 13.0 of
// pnpmJSONVersionRe, is not read.
var supportedPnpmVersions = map[string]bool{"5": true, "5.1": true, "5.2": true, "5.3": true,
	"5.4": true, "6.0": true, "6.1": true, "9.0": true}

// pnpmSortedVersions are the versions of the releases that write a document's top-level keys in
// lexical order, pnpm 3 to 5 (`sortKeys: true` in lockfile-file's write.ts at v3.0.0 and v5.18.9),
// so `dependencies`, `devDependencies` and `importers` come before lockfileVersion. pnpm 6 and later
// write lockfileVersion first (sortLockfileKeys.ts at v6.0.0).
var pnpmSortedVersions = map[string]bool{"5": true, "5.1": true, "5.2": true}

// pnpmJSONVersionRe matches the first two lines of a document in the 13.0 format, which pnpm 12.19
// and later write with the experimental `lockfile.format: v13` and pnpm 13's first prerelease by
// default (LockfileFormat in next_format.rs at v12.30.1 and v13.0.0-alpha.0): JSON indented with
// tabs, a comma after each last entry, `lockfileVersion` first.
var pnpmJSONVersionRe = regexp.MustCompile(`(?m)^\{\r?\n\t"lockfileVersion": "([0-9.]+)",\r?$`)

// pnpmPlainVersions are the lockfileVersion values pnpm writes as plain YAML numbers: pnpm 3 to 7
// keep theirs as a number, which js-yaml's dump writes plain, and pnpm 8 and later as a string,
// which it quotes (LOCKFILE_VERSION and LOCKFILE_VERSION_V6 in packages/constants at v7.33.7 and
// v8.15.9).
var pnpmPlainVersions = map[string]bool{"5": true, "5.1": true, "5.2": true, "5.3": true, "5.4": true}

// pnpmReadMajor reports whether a lockfileVersion validLockfileVersion takes has an integer part
// of 5, 6 or 9, a major version this table reads, after any leading zeros.
func pnpmReadMajor(version string) bool {
	integer, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(integer)
	return err == nil && (major == 5 || major == 6 || major == 9)
}

// parsePnpm reads the packages of a pnpm-lock.yaml, lockfileVersion 5, 6 and 9.
//
// The file is read by a line scanner over the layout pnpm writes, not a YAML parser: every
// section has a fixed indentation, a package's key is at two spaces, and its fields at four. A
// scanner keeps a few strings at a time rather than a tree of the whole document, and has no
// anchors or nesting to exhaust: an anchor, alias or tag leaves the file not modeled. A file with
// no lockfileVersion line is not read, and one that is hand-written in another YAML style, a form
// that could hold entries the scanner does not read included, is not modeled and lists nothing,
// which is why the layout is stated in the README.
//
// Two sources are read: `packages:` lists every package, and the importers (`importers:` in
// versions 6 and 9, the top-level maps in 5) record what the project and its workspace members
// declare, which is what makes a package direct: the importer `.`, and the top-level maps in
// version 5, are the project root, and any other importer is a workspace member. Only version 5
// and 6 entries have a dev flag and a requiresBuild mark, so an indirect package in a version 9
// lockfile has no dependency type, and no package in one has an install-script mark.
func parsePnpm(data []byte) parseResult {
	// pnpm removes a byte order mark before it reads the file.
	data = devclients.StripBOM(data)
	// js-yaml refuses a NUL anywhere in the file, a comment included, and a control character
	// in a scalar (yamlUnprintableLine), which the scan would skip or read as text, so such a
	// file is not modeled.
	if line := yamlUnprintableLine(data); line > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	var (
		declared                   string
		section                    string
		importer, depType, curName string
		currentEntry               *pnpmEntry
		inResolution               bool
		entries                    []*pnpmEntry
		directs                    = make(map[string]pnpmDeclared)
		// byKey are the declarations whose value names a package by its `packages:` key rather
		// than by a version, such as a git or tarball URL, keyed by that key.
		byKey = make(map[string]pnpmDeclared)
		// setupDirects and setupByKey are the declarations of the document before the lockfile,
		// which resolve only that document's packages, as pnpm keeps its setup and the project's
		// graph apart.
		setupDirects, setupByKey  = directs, byKey
		malformedLine, sawVersion = 0, false
		budget                    recordBudget
		// Whether the current document has an `importers:` key or a top-level dependency map.
		sawImporters, sawTopLevelDeps bool
		// topRank is the highest pnpmTopLevelRank of the current document's keys so far, and
		// beforeVersionLine the first top-level key of either document before its
		// lockfileVersion, apart from one pnpmSortedVersions writes there, whose first line is
		// sortedLine. sortedMapping is the first dependency under one written as a mapping, which
		// no 5.x document has.
		topRank, beforeVersionLine, sortedLine, sortedMapping int
		// documents counts the `---` lines read, and leadingMarker is whether the first one is the
		// file's first line. sawTopKey is whether a key at column 0 was read.
		documents                int
		leadingMarker, sawTopKey bool
		// leadingExact is whether the first `---` line is exactly that, with no comment after it.
		leadingExact bool
		// setupDeclared is the setup document's lockfileVersion, and sawMainKey whether the
		// document after it has a key at column 0.
		setupDeclared string
		sawMainKey    bool
		// versionUnsupported is set when either document declares a lockfileVersion this table
		// does not read.
		versionUnsupported bool
		// versionOpen is set on a `lockfileVersion:` line with no value, whose value js-yaml
		// reads from a deeper next line, until the next content line.
		versionOpen bool
		// In the document before the lockfile, setupRoots are the packages its importer declares,
		// each with its dependency type, and setupEdges the dependencies its `snapshots:` record
		// for each package, by `name@version`, each counted as a declared name.
		setupRoots []pnpmSetupRoot
		setupEdges = make(map[string][]string)
		snapshot   string
		// snapshotKeys are the lockfile document's snapshot keys, without a leading `/`, by the
		// `packages:` key they belong to, which pnpmSkipKey writes, snapshotCount counts them, and
		// snapshotsPartial is set when one past the cap is not kept.
		snapshotKeys     = make(map[string][]string)
		snapshotCount    int
		snapshotsPartial bool
		// latePatches is, for each `packages:` key with snapshots kept, the patch hash digest
		// its snapshots past the cap name, or pnpmPatchConflict when they disagree, so a
		// disagreement past the cap is still seen without keeping those keys.
		latePatches    = make(map[string]string)
		inSnapshotDeps bool
		// snapshotFresh is set after a snapshot key with no value on its line, until the first
		// line below it is checked.
		snapshotFresh bool
	)
	// explicitLine is the line of a `? key` in `packages:` or `snapshots:` until the `:` line after
	// it is read, and explicitRead is the same line for the check of its form.
	explicitLine, explicitRead := 0, 0
	// unmodeledLine is the line of a resolution field resolutionUnmodeled marks, of a key line
	// that starts with a flow collection, of a `---` with content at a document's start, or of a
	// null snapshot.
	unmodeledLine := 0
	// valueUnmodeledLine is the first line of an entry value pnpmPackageLine leaves unmodeled,
	// after which the scan reads on.
	valueUnmodeledLine := 0
	// nullSnapshotLine is the line of a lockfile snapshot key with no value on its line, until a
	// deeper line gives it one. pnpm 9 and 10 copy each snapshot with Object.assign, which throws
	// for a null one (convertToLockfileObject in lockfileFormatConverters.ts at v9.15.9 and
	// v10.33.0), and pnpm 11 spreads it, which reads null as no fields (at v11.29.0). pnpm writes
	// `{}` for a snapshot with no fields, never null, so a null snapshot is not modeled.
	nullSnapshotLine := 0
	// nesting follows the block collections open at each content line, and keyStack the keys
	// of the block mappings open there.
	nesting := newYAMLNesting(&budget)
	var keyStack pnpmKeyStack
	// flowKeys is the one key set every flow mapping's keys are checked against.
	var flowKeys pnpmFlowKeys
	// Past maxRecordsPerFile records the scan reads on, for the lockfileVersion line and tab
	// indentation, without keeping another entry or declaration.
	// markUnmodeled marks a value in a form pnpm's writer never emits, at a key whose value pnpm 9
	// and 10 dereference, as valueUnmodeledLine, so the scan reads on. js-yaml's dump writes the
	// importers, the dependency maps and each importer dependency as block mappings at fixed
	// columns, and each dependency's `version` and each member of a package's or snapshot's
	// dependency map as a plain or quoted string (convertToLockfileFile, sortLockfileKeys and
	// writeWantedLockfile's LOCKFILE_YAML_FORMAT in lockfile/fs at v9.15.9 and v10.33.0). At those
	// tags revertProjectSnapshot reads an importer's fields and moveSpecifiers destructures each
	// importer dependency (lockfile/fs lockfileFormatConverters.ts), the lockfile walker passes an
	// importer dependency's `version` and each member of a package's or snapshot's dependency map
	// to refToRelative and its startsWith (lockfile/walker), pkgSnapshotToResolution reads a
	// package's `resolution` (lockfile/utils), which a null `packages:` entry leaves its snapshot
	// without, and pnpm 9 takes a 9.0 file with a null `snapshots:` for the version 6 layout and
	// pnpm 10 reads no package from it. A null `importers:`, `packages:`, importer dependency map
	// or snapshot dependency map is read as empty at both tags (`?? {}`, `== null`, `?.` and a
	// spread), a null `specifiers` or `specifier` is replaced or compared as a stale one is
	// (revertProjectSnapshot builds `specifiers` anew), and a null snapshot is nullSnapshotLine's.
	markUnmodeled := func(line int) {
		if valueUnmodeledLine == 0 || line < valueUnmodeledLine {
			valueUnmodeledLine = line
		}
	}
	// curNameLine is the line of the importer dependency curName names, which pnpm writes with its
	// fields below it, and curVersion whether its `version` was read. moveSpecifiers destructures
	// `version` from each importer dependency, and the walker passes it to refToRelative, so one
	// with no `version` is not modeled.
	curNameLine, curVersion := 0, false
	// depForm marks an importer or top-level dependency at line written as a scalar, the 5.x
	// form, or as a mapping of `specifier` and `version`, the form 6.0 and later write (and the only
	// one both tags read), checked at its first field, when the document's lockfileVersion is not
	// written with it. A dependency read before the document's lockfileVersion is one of the 5.x
	// form or is out of the writer's key order, which the version line decides.
	depForm := func(line int, scalar bool) {
		if !sawVersion && !scalar && sortedMapping == 0 {
			sortedMapping = line
		}
		if sawVersion && validLockfileVersion(declared) && pnpmLegacyVersion(declared) != scalar {
			markUnmodeled(line)
		}
	}
	// closeDep ends the importer dependency curName names.
	closeDep := func() {
		if curName != "" && !curVersion {
			markUnmodeled(curNameLine)
		}
		curName, curVersion = "", false
	}
	// nullKeyLine is the line of such a key with no value on its line, and nullKeyColumn its
	// column, until the next content line: js-yaml reads the key as null when that line is at the
	// key's column or less, a sequence item at its column aside, and as the key's value otherwise.
	nullKeyLine, nullKeyColumn := 0, 0
	// dependencyMapOpen is set under a lockfile document's package's or snapshot's
	// `dependencies:` or `optionalDependencies:` with no value on its line, until the next line at
	// four spaces or less.
	dependencyMapOpen := false
	// dependencyLine checks a line of a lockfile document's package or snapshot, at indent, for
	// the forms pnpm writes a dependency map in: `dependencies:` or `optionalDependencies:` at
	// four spaces with nothing on its line and its members below it at six, or with `{}` or a
	// null, which both tags read as empty, and each member as `name: version`, the version a plain
	// or quoted string. Any other value on the key's line, a member at another column, a line
	// deeper than a member, and a member with no value, a null, a non-string scalar, a flow
	// collection or a sequence item, which the walker passes to refToRelative, are not modeled.
	dependencyLine := func(number, indent int, text string) {
		switch {
		case indent <= 4:
			name, _, isPair := splitKeyRaw(text)
			dependencyMapOpen = false
			if indent == 4 && isPair && (name == "dependencies" || name == "optionalDependencies") {
				if _, raw, _ := splitKeyRaw(text); strings.Trim(raw, " \t") == "" {
					dependencyMapOpen = true
				} else if !pnpmMapValueRead(text) {
					markUnmodeled(number)
				}
			}
		case dependencyMapOpen && (indent != 6 || pnpmDependencyUnmodeled(text)):
			markUnmodeled(number)
		}
	}
	// nullValue marks a key line at column whose value is null on its line, and opens nullKeyLine
	// for one with no value on its line. It reports whether the value is null on its line.
	nullValue := func(number, column int, trimmed string) bool {
		_, raw, _ := splitKeyRaw(trimmed)
		switch raw = strings.Trim(raw, " \t"); {
		case yamlNullScalar(raw):
			markUnmodeled(number)
			return true
		case raw == "":
			nullKeyLine, nullKeyColumn = number, column
		}
		return false
	}
	flush := func() {
		if currentEntry != nil && budget.record() {
			entries = append(entries, currentEntry)
		}
		currentEntry, inResolution = nil, false
	}
	// declare keeps in into the most direct relationship and, apart from it, the broadest
	// dependency type of every declaration, as when entries merge, so the order of the importers
	// does not decide either.
	declare := func(into map[string]pnpmDeclared, key, declaredType string) {
		relationship := relationshipDirectWorkspace
		if importer == "." {
			relationship = relationshipDirectRoot
		}
		current, seen := into[key]
		if !seen && !budget.name() {
			return
		}
		if relationshipRank[relationship] > relationshipRank[current.relationship] {
			current.relationship = relationship
		}
		current.dependencyType = declaredDependencyType(current.dependencyType, declaredType)
		into[key] = current
	}
	record := func(line int, name, value, declaredType string) {
		// A name longer than a package name can be is not combined with a value, so a long name
		// repeated over many lines costs no memory. pnpm's walker resolves such a name, as an
		// alias of a package whose name is in the grammar, with no check of its length
		// (refToRelative in lockfile/walker at v9.15.9 and v10.33.0), so which package it names
		// is not established and the file is not modeled, at the name's line.
		if len(name) > maxNameLen {
			markUnmodeled(line)
			return
		}
		if budget.namesSpent {
			return
		}
		// pnpm 5.x writes a peer suffix after `_`, and 6.0 and later write it in parentheses, so a
		// `_` in a later version's value is part of a name, as in an alias's `1.2.3_tools@2.0.0`.
		legacy := pnpmLegacyVersion(declared)
		// A value that is not a version names the package's key: the key itself, as an alias or
		// a host-prefixed path is written, or the key after `name@`, as pnpm 9 writes a git or
		// tarball dependency's URL. Both are kept, and the entry's key picks the one that applies.
		if value != "" && !pnpmVersionValue(value, legacy) && !strings.HasPrefix(value, "link:") {
			declare(byKey, value, declaredType)
			declare(byKey, name+"@"+value, declaredType)
			// pnpm writes an importer's version with the peer and patch suffix of the package and
			// its `packages:` key without it, so that form is declared too.
			bare := pnpmWithoutSuffix(value)
			if bare != value {
				declare(byKey, bare, declaredType)
				declare(byKey, name+"@"+bare, declaredType)
			}
			// A setup dependency from a named registry, a tarball or a directory is a root by its
			// key, in both forms.
			if dependencyTypeRank[declaredType] < dependencyTypeRank[dependencyTypeDev] {
				setupRoots = append(setupRoots, pnpmSetupRoot{bare, declaredType},
					pnpmSetupRoot{name + "@" + bare, declaredType})
			}
		}
		// An alias's value names the package it resolves to: `real@1.0.0` in version 9, and
		// `/real@1.0.0` or `/real/1.0.0` before. A `link:` or `file:` value names no package.
		if value != "" && !pnpmVersionValue(value, legacy) {
			realName, version := splitLockKey(value)
			if nameRe.MatchString(realName) && version != "" && version[0] >= '0' && version[0] <= '9' {
				name, value = realName, version
			}
		}
		value = pnpmStripPeers(value, legacy)
		if name == "" || value == "" || value[0] < '0' || value[0] > '9' {
			return
		}
		declare(directs, name+"\x00"+value, declaredType)
		if dependencyTypeRank[declaredType] < dependencyTypeRank[dependencyTypeDev] {
			setupRoots = append(setupRoots, pnpmSetupRoot{name + "@" + value, declaredType})
		}
	}
	comments := 0
	// twoDocuments reports a second `---` line at column 0, so a leading one starts pnpm 11's
	// setup document only when a lockfile document follows it, and a file of one document after
	// a leading `---` is read as the lockfile, as pnpm 10 reads it.
	twoDocuments, markers, documentEnded := false, 0, false
	// envOnly reports a line `  .:` followed by one starting `    configDependencies:`, which
	// pnpm 11 takes, in a file that starts with `---` and has no second `---`, as the setup
	// document alone, its empty lockfile document and the `---` before it trimmed off
	// (envOnlyDocument in yamlDocuments.ts at v11.29.0).
	envOnly, rootImporter := false, false
	// js-yaml takes `---#` as a marker only at the file's start, and a later `---` only before
	// white space or the line's end (testDocumentSeparator).
	forEachLine(data, func(number int, line string) bool {
		envOnly = envOnly || rootImporter && strings.HasPrefix(line, "    configDependencies:")
		rootImporter = number > 1 && line == "  .:"
		cut, _ := cutTrailingComment(line)
		if strings.TrimRight(cut, " \t") == "---" ||
			number == 1 && strings.HasPrefix(line, "---#") {
			markers++
		}
		twoDocuments = markers >= 2
		return !twoDocuments
	})
	// blockKey is the indentation of the key whose block scalar is open, or -1, and blockText its
	// content's indentation once known.
	blockKey, blockText := -1, 0
	forEachLine(data, func(number int, line string) bool {
		// A block scalar's content lines are text, a `#` in them included.
		switch content, refused := yamlBlockContent(line, &blockKey, &blockText); {
		case refused:
			unmodeledLine = number
			return false
		case content:
			return true
		}
		// js-yaml's white space is a space or a tab (is_WHITE_SPACE), so a line with only a
		// no-break or other Unicode space is content, not a blank line.
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		// A document in the JSON format of a version this table does not read is that version's,
		// not a flow mapping pnpm never writes, at the start of the file or after the `---` that
		// ends the setup document, which stays YAML.
		if line == "{" && !documentEnded && (documents <= 1 && !sawTopKey || documents == 2 && !sawMainKey) {
			if found := pnpmJSONVersionRe.FindSubmatch(data); found != nil {
				if version := string(found[1]); validLockfileVersion(version) && !supportedPnpmVersions[version] {
					versionUnsupported = true
					return false
				}
			}
		}
		written := line
		// js-yaml writes an explicit key only for a `packages:` or `snapshots:` key, as `? key` at
		// two spaces and a `:` line after it, so any other explicit key, a tab in either line, or
		// another line after the key, is not modeled. It holds no tab ambiguity, so the file is not
		// left undecided as a Berry yarn.lock is.
		if explicitRead > 0 {
			if !yamlExplicitValueRead(line, 2) {
				unmodeledLine = explicitRead
				return false
			}
			explicitRead = 0
		} else if yamlExplicitKey(line) {
			if section != "packages" && section != "snapshots" || !yamlExplicitKeyRead(line, 2) {
				unmodeledLine = number
				return false
			}
			explicitRead = number
		}
		// A comment after a line's content, which pnpm never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// pnpm writes no anchor, alias or tag (scanYAMLLine), which js-yaml reads, an alias to
		// an anchor before it included, so a line with one is not modeled.
		if property {
			unmodeledLine = number
			return false
		}
		// js-yaml writes any multi-line string as a block scalar, such as a package's
		// `deprecated` message or a peer range, and its content is skipped. Where the scanner
		// reads the value, the header would be read as it, and js-yaml reads the text below as
		// the value, which pnpm never writes there, so it is not modeled there. The field after
		// an explicit key's `:` is read one level below the key, as at four spaces in `packages:`.
		// js-yaml's dump writes a multi-line string in a list as `- |-`, whose content is
		// deeper than the dash.
		lineIndent := len(line) - len(strings.TrimLeft(line, " "))
		header, headerIndent := trimmed, lineIndent
		field, compact := cutSeparator(trimmed)
		if compact {
			header, headerIndent = field, headerIndent+len(trimmed)-len(field)
		}
		item, dash := yamlSequenceItem(header)
		base := headerIndent
		header, headerIndent = item, headerIndent+len(header)-len(item)
		// A flow collection is read whole, as a `: ` inside it is no key's, and yamlLineCloses
		// refuses one with text after it, such as a `{a: 1}: b` key after a dash.
		key, raw, separated := "", header, false
		if header == "" || (header[0] != '{' && header[0] != '[') {
			key, raw, separated = splitKeyRaw(header)
		}
		at, readIndent := headerIndent, headerIndent
		if !separated {
			// A bare header after a dash is the item, deeper than the dash, and after an explicit
			// key's `:` the key's value, which the scanner reads.
			key, raw, at = "", header, base+dash
			if dash < 0 {
				at = lineIndent
			}
			if compact && dash < 0 {
				readIndent = lineIndent
			}
		} else if compact && dash < 0 {
			// An explicit key's compact field is read one level below its key, the `:` line's
			// indentation and two, whatever follows its `:`.
			readIndent = lineIndent + 2
		}
		if indicator, block := yamlBlockHeader(raw); block && (separated || dash >= 0 || compact) {
			if pnpmBlockRead(section, key, readIndent, depType != "", inResolution,
				inSnapshotDeps) {
				unmodeledLine = number
				return false
			}
			blockKey = at
			if blockText = 0; indicator > 0 {
				blockText = blockKey + indicator
			}
		}
		// js-yaml reads such a line as a plain scalar, which no key or value of a lockfile is, and
		// which it refuses where a mapping entry is due.
		if strings.TrimFunc(trimmed, javascriptSpace) == "" {
			unmodeledLine = number
			return false
		}
		// A tab in a block collection's indentation is refused (readBlockMapping and
		// readBlockSequence at 4.1.0), but after spaces deeper than an empty key's column js-yaml
		// reads a flow collection or a scalar as that key's value, and after spaces deeper than a
		// plain scalar's key it reads the line as more of that scalar, neither of which pnpm
		// writes, so such a line is not modeled, and is malformed elsewhere. readPlainScalar reads
		// a line deeper than a plain scalar's key as text whatever it starts with, a `- ` included.
		// At a document's start readBlockMapping and readBlockSequence step aside for the tab, and
		// composeNode reads a flow collection or a scalar, or nothing for a `- `, `? ` or `: `, so
		// js-yaml reads a flow collection or a scalar there and refuses anything else, a key
		// included, as text after the document's end (readDocument at 4.1.0), never for the tab,
		// so each is not modeled. After a `...` line js-yaml reads a document the same way, and
		// pnpm refuses one there.
		docStart := documentEnded || !sawTopKey && documents <= 1 || documents == 2 && !sawMainKey
		if strings.TrimLeft(line, " ")[0] == '\t' {
			if docStart || nesting.closed >= 0 && nesting.closedPlain && lineIndent > nesting.closed ||
				nesting.pending >= 0 && lineIndent > nesting.pending &&
					!yamlBlockAfterTab(strings.TrimLeft(trimmed, " \t")) {
				unmodeledLine = number
			} else {
				malformedLine = number
			}
			return false
		}
		// js-yaml nests block collections by column, and yamlNesting refuses a line at a column
		// no open collection takes, such as a field deeper than a value that ends on its key's
		// line or a line at a sequence's column that is no item, and leaves a line js-yaml folds
		// into a plain scalar unmodeled.
		// A document marker at column 0 is no node, and a new document opens no collection.
		// js-yaml reads `---` followed by anything as the first document's marker before any
		// content, and elsewhere a marker needs white space or the line's end after it
		// (readDocument and testDocumentSeparator at 4.1.0), so a later `---#foo: bar` is a key.
		// pnpm 11 hands js-yaml each of its two documents apart (extractEnvDocument and
		// extractMainDocument in yamlDocuments.ts at v11.29.0), so each starts as a file does.
		// At a document's start js-yaml reads `---` as the marker whatever follows it, and the
		// rest of the line, after any spaces or tabs, as content (readDocument at 4.1.0), which
		// pnpm never writes, so a `---` with content after it there is not modeled, except `---#`
		// at the file's start, which is read below as the marker and a comment. A comment after
		// spaces or tabs is cut above, so `--- # note` is no content.
		documentStart := !sawTopKey && (documents == 0 || documents == 1 && leadingMarker) ||
			documents == 2 && !sawMainKey
		if lineIndent == 0 && documentStart && len(trimmed) > 3 && strings.HasPrefix(trimmed, "---") &&
			(trimmed[3] != '#' || documents > 0) {
			unmodeledLine = number
			return false
		}
		// js-yaml reads a document's root mapping at the column of its first line, indented
		// included (readDocument at 4.1.0), which pnpm never writes, so an indented first line of
		// either document is not modeled rather than skipped with the keys under it.
		if lineIndent > 0 && docStart {
			unmodeledLine = number
			return false
		}
		// A sequence item as a document's first line is a root sequence (composeNode at 4.1.0),
		// which pnpm never writes, so it is not modeled, as a scalar or flow root is, rather than
		// read on to a missing lockfileVersion.
		if docStart && yamlDashLine(trimmed) {
			unmodeledLine = number
			return false
		}
		verdict, child := yamlNestingRead, false
		// parent is the column of the key whose value the line before left open, whose first
		// line js-yaml reads at whatever column it is at.
		parent := nesting.pending
		dashesKey := strings.HasPrefix(trimmed, "---#") && (documents > 0 || sawTopKey)
		if lineIndent == 0 && (yamlMarkerLine(trimmed, "---") && !dashesKey || yamlMarkerLine(trimmed, "...")) {
			nesting = newYAMLNesting(&budget)
			keyStack.reset()
		} else {
			verdict, child = nesting.line(nesting.shapeOf(trimmed, lineIndent, yamlExplicitKey(line)))
		}
		switch verdict {
		case yamlNestingMalformed:
			malformedLine = number
			return false
		case yamlNestingRefused, yamlNestingUnmodeled:
			unmodeledLine = number
			return false
		}
		// js-yaml reads a lockfileVersion from the line after its key, which pnpm never writes.
		if openVersion := versionOpen; openVersion && child {
			unmodeledLine = number
			return false
		}
		versionOpen = false
		// js-yaml reads a flow collection that starts a block line as a complex key, keyed by the
		// key's string (storeMappingPair at 4.1.0), or as the value of the key above it, or refuses
		// it, and pnpm's writer emits none of them (it writes a multi-line value as a block
		// scalar, whose lines are skipped above), so such a line in any section and at any column
		// is not modeled, whether or not it closes, a resolution's keys and its value on the line
		// after `resolution:` included. After a sequence item's dash or an explicit value's `:`,
		// js-yaml also reads one followed by `: ` as a compact mapping's key, as in `- {a: 1}: b`,
		// which is not modeled either.
		if trimmed[0] == '[' || trimmed[0] == '{' || (dash >= 0 || compact) && yamlFlowKey(header) {
			unmodeledLine = number
			return false
		}
		// js-yaml refuses a double-quoted scalar with an escape YAML does not define, and a
		// quoted scalar or flow collection pnpm writes closes on its line, so each line's key and
		// value are checked, and one still open at the line's end, which js-yaml reads on over
		// the next lines, is not modeled.
		switch yamlLineVerdictV4(trimmed) {
		case yamlNestingMalformed:
			malformedLine = number
			return false
		case yamlNestingRefused, yamlNestingUnmodeled:
			unmodeledLine = number
			return false
		}
		// js-yaml keys a mapping by the String of a plain key it reads as another type, so two
		// spellings such as `2020-01-01` and `2020-01-01T00:00:00Z` are one key it refuses as a
		// repeat, and `<<` merges a mapping (storeMappingPair at 4.1.0). pnpm's writer quotes such
		// a key, so a plain one in any mapping, an explicit key's included, is not modeled.
		typedKey := separated && yamlPlainKeyTyped(header, key)
		if explicit, found := strings.CutPrefix(header, "? "); found {
			explicit = strings.Trim(explicit, " \t")
			typedKey = yamlPlainKeyTyped(explicit, explicit)
		}
		if typedKey {
			unmodeledLine = number
			return false
		}
		// js-yaml refuses a key repeated in a flow mapping (storeMappingPair from
		// readFlowCollection at 4.1.0), so one the scanner does not read, such as `engines`, is
		// checked by flowMap, a repeat in it malformed as in a block mapping, and one flowMap does
		// not read in full, a mapping in a flow sequence included, is not modeled. A package's
		// resolution is read by pnpmPackageLine, except past the record cap, where it reads no
		// line, and in an opaque entry, whose lines it checks only for what js-yaml refuses
		// anywhere, so there it is checked here. A check keeps no value and reuses flowKeys, so
		// it costs nothing that grows with the file.
		flowValue := strings.Trim(raw, " \t")
		resolutionRead := section == "packages" && separated && key == "resolution" && readIndent == 4 &&
			!budget.recordsSpent && (currentEntry == nil || !currentEntry.opaque)
		if flowValue != "" && flowValue[0] == '{' && !resolutionRead {
			switch flowMap(flowValue, nil, &flowKeys, &budget) {
			case yamlNestingRead:
			case yamlNestingMalformed:
				malformedLine = number
				return false
			default:
				unmodeledLine = number
				return false
			}
		} else if flowValue != "" && flowValue[0] == '[' && strings.IndexByte(flowValue, '{') >= 0 {
			unmodeledLine = number
			return false
		}
		// js-yaml refuses a key repeated in any block mapping (storeMappingPair from
		// readBlockMapping at 4.1.0), and pnpm refuses the file, so every key is checked in the
		// mapping open at its column, compared decoded. Every line closes the mappings deeper than
		// its indentation, a bare dash's included, and a key after a dash or an explicit value's
		// `:` starts a mapping. Past maxRecordsPerFile keys held at once no key is kept and the
		// declared names are spent, as a pnpmMappingKeys past its cap does, so the result is
		// truncated rather than read as complete with a repeat unseen.
		mappingKey, keyed := key, separated
		if explicit, found := strings.CutPrefix(header, "? "); found {
			mappingKey, keyed = unquote(strings.Trim(explicit, " \t")), true
		}
		keyStack.close(lineIndent)
		if keyed {
			if keyStack.key(mappingKey, headerIndent, dash >= 0 || compact, &budget) {
				malformedLine = number
				return false
			}
		}
		// js-yaml reads a mapping at the column of its first line, and pnpm writes a section's
		// keys at two spaces, an importer's maps at four, their dependencies at six and a
		// dependency's fields at eight (a version 5 or 6 top-level map's dependencies at two),
		// so a first line at another column holds entries the scanner would not read, and the
		// file is not modeled rather than listed without them.
		if child && pnpmChildOffColumn(section, parent, lineIndent, depType != "" || inSnapshotDeps,
			curName != "") {
			unmodeledLine = number
			return false
		}
		// A sequence that starts an empty key's value, deeper than the key or at its column,
		// where the scanner reads a key, is one pnpm never writes there.
		dashLine := !compact && (trimmed == "-" || strings.HasPrefix(trimmed, "- ") ||
			strings.HasPrefix(trimmed, "-\t"))
		keyColumn := lineIndent == 0 || lineIndent <= 4 && (section == "packages" ||
			section == "snapshots" || section == "patchedDependencies") ||
			section == "importers" && (lineIndent <= 4 || lineIndent == 6 && depType != "") ||
			section == "toplevel" && lineIndent <= 2
		if dashLine && keyColumn && child {
			unmodeledLine = number
			return false
		}
		if nullKeyLine > 0 {
			if lineIndent < nullKeyColumn || lineIndent == nullKeyColumn && !dashLine {
				markUnmodeled(nullKeyLine)
			}
			nullKeyLine = 0
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		// A file that starts with `---` and has a second one has the document before the lockfile
		// first, and one with only the first is the lockfile, as pnpm 10 reads it.
		inSetup := documents == 1 && leadingMarker
		// js-yaml ends a document at a `...` line, and refuses what follows it but the `---` that
		// pnpm 11 splits its two documents on before js-yaml reads each.
		if documentEnded && (indent > 0 || !inSetup || trimmed != "---") {
			unmodeledLine = number
			return false
		}
		if indent == 0 && yamlSeparatorLine(line) {
			unmodeledLine = number
			return false
		}
		if indent == 0 {
			if explicitLine > 0 {
				unmodeledLine = explicitLine
				return false
			}
			if nullSnapshotLine > 0 {
				markUnmodeled(nullSnapshotLine)
				nullSnapshotLine = 0
			}
			flush()
			closeDep()
			// A setup snapshot's open dependency map ends with its section, so no line of the
			// lockfile document is judged as one of its dependencies.
			importer, depType, inSnapshotDeps = "", "", false
			section, dependencyMapOpen = "", false
			// js-yaml's readDocument skips separation, a comment included, right after a
			// document's first `---`, so `---#note` is the marker there, and the comment is
			// flagged. Anywhere else it is a scalar, or a key such as `---#foo: bar`.
			if documents == 0 && !sawTopKey && strings.HasPrefix(trimmed, "---#") {
				comments, trimmed = comments+1, "---"
			}
			if trimmed == "---" {
				documentEnded = false
				// pnpm 11 writes the bootstrap of its own version and configDependencies as a YAML
				// document before the lockfile, the file starting `---` and the lockfile after a
				// second `---` line (yamlDocuments.ts), and js-yaml reads any other file as a single
				// document. Both documents are read, each with its own keys.
				// pnpm 11 splits the file only where it starts with a `---` line and at the next
				// `---` line, each exactly that, after it turns CR LF into LF (extractMainDocument
				// and extractEnvDocument in yamlDocuments.ts at v11.29.0), and pnpm 10 refuses
				// two documents, so a marker js-yaml reads that is not exactly `---` there, such as
				// `--- # main`, is not modeled.
				switch {
				case documents == 0 && !sawTopKey:
					documents, leadingMarker = 1, number == 1 && (twoDocuments || envOnly && written == "---")
					leadingExact = written == "---"
				case documents == 1 && leadingMarker && (!leadingExact || written != "---"):
					unmodeledLine = number
					return false
				case documents == 1 && leadingMarker:
					// Each document declares its own lockfileVersion, as pnpm writes the setup
					// document's (createEnvLockfile in envLockfile.ts), and the setup document's is
					// checked here, before the lockfile's is read.
					if !sawVersion || !validLockfileVersion(declared) {
						malformedLine = number
						return false
					}
					documents, setupDeclared, declared, sawVersion = 2, declared, "", false
					sawImporters, sawTopLevelDeps, topRank = false, false, 0
					directs, byKey = make(map[string]pnpmDeclared), make(map[string]pnpmDeclared)
				default:
					unmodeledLine = number
					return false
				}
				return true
			}
			// `... #note` is the marker, its comment cut above, and `...#note` no marker but a
			// scalar, which js-yaml refuses as it does any top-level line with no key.
			if yamlMarkerLine(trimmed, "...") {
				documentEnded = true
				return true
			}
			key, value, isPair := splitKeyValue(trimmed)
			if !isPair {
				unmodeledLine = number
				return false
			}
			sawTopKey, sawMainKey = true, sawMainKey || documents == 2
			// pnpm writes each document's top-level keys in sortLockfileKeys' order, so every
			// line the scan reads comes after the document's lockfileVersion and setup
			// dependencies are known before the snapshots that record theirs. A key out of that
			// order is held, so a version this table does not read, later in the document, still
			// decides the warning, and a key before the document's lockfileVersion is held until
			// the end, so a document with none stays malformed. pnpm 3 to 5 write the keys in
			// lexical order, so one that sorts before lockfileVersion is out of order only when the
			// version is none of theirs, and its lines are read by the 5.x layout until then.
			switch rank := pnpmTopLevelRank(key); {
			case !sawVersion && documents == 0 && (key == "importers" || key == "dependencies" || key == "devDependencies"):
				if sortedLine == 0 {
					sortedLine = number
				}
			case !sawVersion && key != "lockfileVersion":
				if beforeVersionLine == 0 {
					beforeVersionLine = number
				}
			case rank > 0 && rank < topRank:
				markUnmodeled(number)
			case rank > 0:
				topRank = rank
			}
			// pnpm reads the top-level dependency maps as the project's own only in a file with no
			// `importers:` (convertFromLockfileFileMutable at v9.15.9), and pnpm 10 never reads
			// them in a 9.0 file (convertToLockfileObject at v10.33.0), which pnpm never writes
			// with them, so a file with both, or a 9.0 file with them, is not modeled.
			topLevelDeps := pnpmDependencyTypes[key+":"] != ""
			if key == "importers" && sawTopLevelDeps || topLevelDeps && (sawImporters || declared == "9.0") ||
				key == "lockfileVersion" && value == "9.0" && sawTopLevelDeps {
				unmodeledLine = number
				return false
			}
			sawImporters, sawTopLevelDeps = sawImporters || key == "importers", sawTopLevelDeps || topLevelDeps
			switch {
			case key == "lockfileVersion":
				declared, sawVersion = value, true
				if sortedLine > 0 && !pnpmSortedVersions[value] && (beforeVersionLine == 0 || sortedLine < beforeVersionLine) {
					beforeVersionLine = sortedLine
				}
				if sortedMapping > 0 {
					markUnmodeled(sortedMapping)
				}
				_, raw, _ := splitKeyRaw(trimmed)
				versionOpen = strings.TrimLeft(raw, " \t") == ""
				// pnpm 7's use-inline-specifiers-lockfile-format adds a suffix to the version of
				// the format it changes, `5.4-inlineSpecifiers`, which this table does not read.
				if base, inline := strings.CutSuffix(value, "-inlineSpecifiers"); inline && validLockfileVersion(base) {
					versionUnsupported = true
					return false
				}
				// js-yaml reads a plain version that starts like a number, such as `9e0`, `5.4e0`,
				// `0x9`, `9.00` or `6.0`, as that number, and pnpm takes the number's text as the
				// version (comverToSemver in _read in read.ts at v9.15.9 and v10.33.0), so `9e0` is
				// 9.0 to pnpm, and pnpm 8 reads the 6.0 layout only for a version whose text starts
				// with `6.` (isExperimentalInlineSpecifiersFormat at v8.15.9), which a plain `6.0`,
				// the number 6, does not. pnpm writes 5 to 5.4 as plain decimals and every later
				// version quoted, so any other plain version that is a number pnpm reads, with an
				// integer part of 5, 6 or 9, is not modeled.
				if plain := strings.Trim(raw, " \t"); plain != "" && strings.IndexByte("+-.0123456789", plain[0]) >= 0 &&
					(!validLockfileVersion(value) || !pnpmPlainVersions[value] && pnpmReadMajor(value)) {
					unmodeledLine = number
					return false
				}
				// A version this table does not read, such as the 13.0 that pnpm 12 writes with
				// its next format's layout, stops the scan, so no line after it is judged by the
				// layout of a version that is read.
				if validLockfileVersion(value) && !supportedPnpmVersions[value] {
					versionUnsupported = true
					return false
				}
			// The setup document's snapshots are read only when its importer declared a setup
			// dependency, whose dependencies they record, and the lockfile document's for their
			// keys.
			case key == "importers" || key == "packages" || (key == "snapshots" && (!inSetup ||
				len(setupRoots) > 0)):
				section = key
				// js-yaml reads a value on the section's line, such as a flow mapping of entries,
				// which pnpm writes only as `{}`, so another is not modeled rather than its
				// entries left out of a file read as complete.
				if !pnpmMapValueRead(trimmed) {
					unmodeledLine = number
					return false
				}
				if key == "snapshots" && !inSetup {
					nullValue(number, 0, trimmed)
				}
			case pnpmDependencyTypes[key+":"] != "":
				section, depType = "toplevel", pnpmDependencyTypes[key+":"]
				if !pnpmMapValueRead(trimmed) {
					unmodeledLine = number
					return false
				}
			// js-yaml refuses a deeper line after a value on the key's line, a flow collection
			// or a quoted scalar, or folds it into a plain one (readBlockMapping and
			// readPlainScalar at 4.1.0), so lines under such a value are not selectors, and are
			// read as under a section the scanner does not read.
			// A flow mapping of selectors on the key's line is not read, and js-yaml refuses a
			// repeat in it, so another value than nothing, `{}` or null is not modeled.
			case key == "patchedDependencies" && !inSetup:
				section = ""
				if !pnpmMapValueRead(trimmed) {
					unmodeledLine = number
					return false
				}
				if _, raw, _ := splitKeyRaw(trimmed); raw == "" {
					section = key
				}
			}
			return true
		}
		// pnpm writes a package's or a snapshot's peer and patch groups in parentheses that each
		// close (dependency-path at v9.15.9), and a key whose groups do not balance, which pnpm's
		// parse reads as a version that is no semver and installs from no tarball, is not
		// modeled, so neither its version nor a patch group inside another is read.
		if (section == "packages" || section == "snapshots") && indent == 2 {
			keyText, _, _ := splitKeyValue(trimmed)
			if written, explicit := strings.CutPrefix(trimmed, "? "); explicit {
				keyText = unquote(strings.Trim(written, " \t"))
			}
			if pnpmGroupsUnbalanced(keyText) {
				unmodeledLine = number
				return false
			}
		}
		// Version 5 and 6 write the project's own dependency maps at the top level, laid out as
		// an importer's are two levels further in.
		mode := section
		if section == "toplevel" {
			mode, importer, indent = "importers", ".", indent+4
		}
		switch mode {
		case "patchedDependencies":
			// pnpm 9 and later write each selector with its `hash` and `path` (PatchFile in
			// lockfile/types at v9.15.9 and v10.33.0). No selector's value is read, because a
			// 9.0 patch's packages read patched NULL whatever the selectors say, and each line is
			// checked only for its form, a repeat included.
			_, raw, separated := splitKeyRaw(trimmed)
			// A line with no key at a selector's or a field's level, which yamlNesting has not
			// refused, is the first line of a scalar value js-yaml reads, which pnpm never writes.
			if !separated && (indent == 2 || indent == 4) {
				unmodeledLine = number
				return false
			}
			// pnpm writes a selector at two spaces and its fields at four, each with its value on
			// its line, and js-yaml reads a selector's fields at the column of the first and
			// refuses a key repeated among them or in a mapping below one, so a line at any other
			// column, which may hold a repeat the scanner does not check, is not modeled.
			if indent != 2 && indent != 4 {
				unmodeledLine = number
				return false
			}
			// A flow mapping of the hash and path is not read, and js-yaml refuses a repeat in
			// it, which pnpm never writes, so it is not modeled.
			if indent == 2 && pnpmFlowValue(raw) {
				unmodeledLine = number
				return false
			}
		case "importers":
			switch {
			case indent == 2:
				var isPair bool
				importer, _, isPair = splitKeyValue(trimmed)
				closeDep()
				depType = ""
				// An importer is a mapping pnpm writes below its key, or `{}`, so a scalar or
				// another value on its line is not modeled.
				// pnpm keys each importer by its directory, `.` for the project's own, never by an
				// empty string, which the scanner reads as no importer.
				if !isPair || !pnpmMapValueRead(trimmed) || importer == "" {
					unmodeledLine = number
					return false
				}
				nullValue(number, lineIndent, trimmed)
			case importer == "":
			case indent == 4:
				// A dependency map is told by its key, quoted or not.
				group, _, isPair := splitKeyValue(trimmed)
				closeDep()
				depType = pnpmDependencyTypes[group+":"]
				if inSetup && importer == "." && depType == "" {
					depType = pnpmSetupDependencyTypes[group+":"]
				}
				if !isPair || depType != "" && !pnpmMapValueRead(trimmed) {
					unmodeledLine = number
					return false
				}
			case depType == "":
			case indent == 6:
				name, value, isPair := splitKeyValue(trimmed)
				_, raw, _ := splitKeyRaw(trimmed)
				raw = strings.Trim(raw, " \t")
				_, dash := yamlSequenceItem(trimmed)
				closeDep()
				// pnpm writes a dependency's version on its line, or its fields below it, so a
				// line with no key, a sequence item or a flow collection as its value is not
				// modeled.
				if !isPair || dash >= 0 || pnpmFlowValue(raw) {
					unmodeledLine = number
					return false
				}
				// A name longer than a package name can be declares nothing, which record decides.
				if pnpmVersionCommented(value) {
					unmodeledLine = number
					return false
				}
				if nullValue(number, lineIndent, trimmed) {
					break
				}
				// 5.x writes a dependency as `name: version` and 6.0 and later as a mapping of its
				// `specifier` and `version`, which depForm checks against the document's
				// lockfileVersion, and a scalar value that is no string, such as `1.0` or `true`,
				// is not one pnpm writes.
				switch {
				case raw == "":
					curName, curNameLine = name, number
				case !yamlScalarItem(raw):
					markUnmodeled(number)
				default:
					depForm(number, true)
					record(number, name, value, depType)
				}
			case curName != "" && indent > 8:
				// pnpm writes a dependency's `specifier` and `version` as scalars on their lines, so
				// a line below one is not modeled.
				markUnmodeled(number)
			case curName != "" && indent == 8:
				// js-yaml scopes a key by its column, so only a field at eight spaces is the
				// dependency's, and a `version` nested deeper under another field is not read.
				// pnpm writes a dependency's fields as keys with their values on their lines, so
				// a line with no key, the dependency's value read from the line after its key,
				// and a `version` whose value js-yaml reads from the next line, are not modeled.
				key, value, isPair := splitKeyValue(trimmed)
				_, raw, _ := splitKeyRaw(trimmed)
				if !isPair || key == "version" && strings.TrimLeft(raw, " \t") == "" {
					unmodeledLine = number
					return false
				}
				depForm(curNameLine, false)
				raw = strings.Trim(raw, " \t")
				switch key {
				case "version":
					curVersion = true
					if pnpmFlowValue(raw) {
						unmodeledLine = number
						return false
					}
					if pnpmVersionCommented(value) {
						unmodeledLine = number
						return false
					}
					if nullValue(number, lineIndent, trimmed) {
						break
					}
					// pnpm writes the version as a string, and a non-string scalar such as
					// `1.0`, `123` or `true` throws in refToRelative.
					if !yamlScalarItem(raw) {
						markUnmodeled(number)
						break
					}
					record(curNameLine, curName, value, depType)
				case "specifier":
					// A null specifier is read as any specifier is, js-yaml's dump writes a
					// multi-line one as a block scalar, and a non-string scalar or a flow collection
					// is not one pnpm writes.
					_, block := yamlBlockHeader(raw)
					if raw != "" && !block && !yamlNullScalar(raw) && !yamlScalarItem(raw) {
						markUnmodeled(number)
					}
				}
			}
		case "packages":
			// The name budget the importers use does not stop the packages.
			verdict := yamlNestingRead
			// The field an explicit key's `:` line holds is read as one at four spaces.
			explicitBefore, fieldIndent, fieldText := explicitLine, indent, trimmed
			if field, separated := cutSeparator(trimmed); explicitBefore > 0 && indent == 2 && separated {
				fieldIndent, fieldText = 4, field
			}
			if !budget.recordsSpent {
				verdict = pnpmPackageLine(&currentEntry, &inResolution, &explicitLine, flush,
					&flowKeys, &budget, number, indent, trimmed)
			}
			if verdict == yamlNestingRead && !budget.recordsSpent {
				switch {
				// An entry key, or an explicit key's `:` line, with no field after it.
				case currentEntry != nil && !currentEntry.started && indent == 2 && explicitLine == 0:
					nullKeyLine, nullKeyColumn = number, 2
					if explicitBefore > 0 {
						nullKeyLine = explicitBefore
					}
				// A `resolution:` with no value on its line.
				case currentEntry != nil && inResolution && currentEntry.resolutionLine == number:
					nullKeyLine, nullKeyColumn = number, 4
				// A runtime's `variants:`, which pnpm writes as a list on the lines below it.
				case currentEntry != nil && inResolution && currentEntry.variantsLine == number:
					nullKeyLine, nullKeyColumn = number, 6
				}
			}
			dependencyLine(number, fieldIndent, fieldText)
			if verdict != yamlNestingRead {
				at := number
				if explicitLine > 0 {
					at = explicitLine
				}
				if verdict == yamlNestingMalformed {
					malformedLine = at
				} else {
					unmodeledLine = at
				}
				return false
			}
			if currentEntry != nil && currentEntry.valueUnmodeled {
				currentEntry.valueUnmodeled = false
				if valueUnmodeledLine == 0 {
					valueUnmodeledLine = number
				}
			}
			// A `? key` whose entry the record cap kept out starts no entry, so the `:` line after
			// it, which is not read, leaves no key open for the next section.
			if budget.recordsSpent {
				explicitLine = 0
			}
			if currentEntry != nil && inSetup {
				currentEntry.setup = true
			}
		case "snapshots":
			// Only the document before the lockfile has its snapshots read, for the dependencies of
			// each package, so a package its importer does not declare takes the dependency type
			// of the declared ones that depend on it. js-yaml writes a key longer than 1,024
			// characters as `? key`, and on the next line `:` alone or `: ` followed by the first
			// field of its value, as in `packages:`, so the key is read from the `? key` line and
			// a compact field as a line at four spaces. A `:` line must follow a `? key` line, and
			// a `? key` line must be followed by one.
			if explicitLine > 0 {
				field, separated := cutSeparator(trimmed)
				if indent != 2 || !separated {
					unmodeledLine = explicitLine
					return false
				}
				explicitLine = 0
				if field == "" {
					return true
				}
				if !inSetup && documents < 2 && yamlNullScalar(field) {
					unmodeledLine = number
					return false
				}
				// A flow mapping after the `:` is the whole value, as on a key's line, and a setup
				// snapshot's other than `{}` holds dependencies the scanner does not read.
				if inSetup && strings.HasPrefix(field, "{") && !pnpmEmptyValue(field) {
					unmodeledLine = number
					return false
				}
				snapshotFresh = snapshotFresh && !strings.HasPrefix(field, "{")
				indent, trimmed = 4, field
			} else if _, stray := cutSeparator(trimmed); indent == 2 && stray {
				unmodeledLine = number
				return false
			}
			// pnpm writes a snapshot as `{}` on its key's line or as fields at four spaces below
			// it, so a first line below the key at another column, a scalar or a sequence there,
			// and a value on the key's line that is neither a flow mapping nor null, such as
			// `.inf` or `'x'`, are not modeled: js-yaml reads them, and pnpm 9 and 10 copy such a
			// snapshot with Object.assign, which copies a string's characters as fields and
			// nothing of a number or a boolean (convertToLockfileObject in
			// lockfileFormatConverters.ts at v9.15.9 and v10.33.0), where a scan of the key alone
			// would list the package as complete. A null one is decided below.
			if snapshotFresh && indent > 2 {
				snapshotFresh = false
				_, _, pair := splitKeyRaw(trimmed)
				if _, dash := yamlSequenceItem(trimmed); indent != 4 || !pair || dash >= 0 || trimmed == "-" {
					unmodeledLine = number
					return false
				}
			}
			name, value, isPair := splitKeyValue(trimmed)
			// A scalar where a snapshot key is due makes `snapshots:` a scalar, which pnpm never
			// writes, in either document.
			if indent == 2 && !isPair && !strings.HasPrefix(trimmed, "? ") {
				unmodeledLine = number
				return false
			}
			if indent == 2 && !strings.HasPrefix(trimmed, "? ") {
				_, raw, _ := splitKeyRaw(trimmed)
				raw = strings.TrimLeft(raw, " \t")
				snapshotFresh = raw == ""
				if raw != "" && raw[0] != '{' && !yamlNullScalar(raw) {
					unmodeledLine = number
					return false
				}
				// pnpm writes a snapshot on its key's line only as `{}`, in either document, so
				// another flow mapping there is not modeled: in pnpm 11's setup document, such as
				// `{dependencies: {dep: 1.0.0}}`, it holds dependencies the scanner does not read
				// (installConfigDeps.ts at v11.29.0), and in the lockfile document js-yaml refuses
				// a key repeated in it (storeMappingPair from readFlowCollection at 4.1.0), which
				// the scanner does not check.
				if raw != "" && raw[0] == '{' && !pnpmEmptyValue(raw) {
					unmodeledLine = number
					return false
				}
			}
			if key, explicit := strings.CutPrefix(trimmed, "? "); explicit && indent == 2 {
				if !doubleQuotedCloses(key) {
					unmodeledLine = number
					return false
				}
				name, value, explicitLine, snapshotFresh = unquote(key), "", number, true
			}
			// A snapshot of the file pnpm 9 and 10 read, not pnpm 11's two documents, that is null
			// is not modeled (nullSnapshotLine): `~` or `null` on its key's line, or no value and
			// no deeper line before the next key, section or the file's end. It is held like the
			// other verdicts judged by a version this table reads, so a later version it does not
			// read still decides the warning.
			if !inSetup && documents < 2 {
				if indent == 2 && nullSnapshotLine > 0 {
					markUnmodeled(nullSnapshotLine)
				}
				switch {
				case indent != 2:
					nullSnapshotLine = 0
				case yamlNullScalar(value):
					nullSnapshotLine = 0
					markUnmodeled(number)
				case strings.Trim(value, " \t") == "":
					nullSnapshotLine = number
				default:
					nullSnapshotLine = 0
				}
			}
			// The lockfile document's snapshot keys are kept for the skipped-package filter of
			// node_modules/.pnpm/lock.yaml, each a dependency path .modules.yaml can name, at most
			// maxRecordsPerFile of them, past which the file is truncated.
			if !inSetup {
				dependencyLine(number, indent, trimmed)
				if indent == 2 && snapshotCount >= maxRecordsPerFile {
					budget.namesSpent, snapshotsPartial = true, true
					full := strings.TrimPrefix(name, "/")
					if base := pnpmSkipKey(full); len(snapshotKeys[base]) > 0 {
						hash := pnpmPatchHash(full[len(base):])
						if known, seen := latePatches[base]; !seen {
							latePatches[strings.Clone(base)] = hash
						} else if known != hash {
							latePatches[base] = pnpmPatchConflict
						}
					}
				} else if indent == 2 {
					snapshotCount++
					full := strings.Clone(strings.TrimPrefix(name, "/"))
					snapshotKeys[pnpmSkipKey(full)] = append(snapshotKeys[pnpmSkipKey(full)], full)
				}
				return true
			}
			switch {
			case indent == 2:
				snapshot, inSnapshotDeps = pnpmWithoutSuffix(name), false
			case indent == 4:
				// The key is compared decoded, so `'dependencies':` is a dependency map too. One
				// with a value on its line other than `{}`, such as a flow mapping, holds
				// dependencies the scanner would not read, so it is not modeled.
				if (name == "dependencies" || name == "optionalDependencies") && !pnpmMapValueRead(trimmed) {
					unmodeledLine = number
					return false
				}
				inSnapshotDeps = isPair && value == "" &&
					(name == "dependencies" || name == "optionalDependencies")
			case indent == 6 && inSnapshotDeps && pnpmDependencyUnmodeled(trimmed):
				unmodeledLine = number
				return false
			case indent == 6 && inSnapshotDeps && pnpmVersionCommented(value):
				unmodeledLine = number
				return false
			case indent == 6 && inSnapshotDeps && value != "" && budget.name():
				bare := pnpmWithoutSuffix(value)
				setupEdges[snapshot] = append(setupEdges[snapshot], name+"@"+bare)
				// A value that is not a version names the package's key: an alias's `real@1.0.0`, or
				// the key after `name@` of a package from a named registry, a tarball or a directory.
				if !pnpmVersionValue(value, pnpmLegacyVersion(declared)) {
					setupEdges[snapshot] = append(setupEdges[snapshot], bare)
				}
			}
		}
		return true
	})
	flush()
	// A scan that stopped at a line it refuses or does not model may not have read the lines
	// under the last key, so an open null key is marked only after the file's last line.
	if nullKeyLine > 0 && malformedLine == 0 && unmodeledLine == 0 && !versionUnsupported {
		markUnmodeled(nullKeyLine)
	}
	if malformedLine == 0 && unmodeledLine == 0 && !versionUnsupported {
		closeDep()
	}
	// A key before its document's lockfileVersion is out of the writer's order once the document
	// has a version, and a document with none, or with one outside the grammar, is malformed.
	if beforeVersionLine > 0 && (sawVersion && validLockfileVersion(declared) || documents == 2 && !sawMainKey) {
		markUnmodeled(beforeVersionLine)
	}
	// The verdicts held to the file's end judge lines by the layout of a version this table reads,
	// so a version it does not read, declared after them, decides the warning instead, as it does
	// when declared before them.
	if explicitRead > 0 && malformedLine == 0 && unmodeledLine == 0 && !versionUnsupported {
		unmodeledLine = explicitRead
	}
	if nullSnapshotLine > 0 && malformedLine == 0 && unmodeledLine == 0 && !versionUnsupported {
		unmodeledLine = nullSnapshotLine
	}
	if valueUnmodeledLine > 0 && malformedLine == 0 && !versionUnsupported &&
		(unmodeledLine == 0 || valueUnmodeledLine < unmodeledLine) {
		unmodeledLine = valueUnmodeledLine
	}
	if unmodeledLine > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: unmodeledLine}
	}
	if explicitLine > 0 && malformedLine == 0 && unmodeledLine == 0 {
		unmodeledLine = explicitLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	if versionUnsupported {
		return parseResult{Unsupported: true}
	}
	// pnpm 11 writes the setup document alone, followed by an empty document, when the project
	// has no lockfile yet (writeEnvLockfile in envLockfile.ts), so an empty document after the
	// setup document takes the setup document's version.
	if documents == 2 && !sawMainKey {
		declared, sawVersion = setupDeclared, true
	}
	if !sawVersion || !validLockfileVersion(declared) {
		return parseResult{Malformed: true}
	}
	major, _ := strconv.Atoi(strings.SplitN(declared, ".", 2)[0])
	if !supportedPnpmVersions[declared] {
		return parseResult{Unsupported: true}
	}
	// An `optional` read as neither true nor false gives no dependency type before 9.0, and pnpm
	// reads it, so the file is not modeled. The setup document is 9.0 or later.
	for _, entry := range entries {
		// The last variant of a list ends with the entry's lines, so it is checked here.
		if entry.variantLine > 0 && !entry.variantWhole() {
			return parseResult{FormUnmodeled: true, ErrorLine: entry.variantLine}
		}
		if major < 9 && !entry.setup && entry.optionalLine > 0 {
			return parseResult{FormUnmodeled: true, ErrorLine: entry.optionalLine}
		}
	}
	pnpmSetupTypes(entries, setupRoots, setupEdges)
	// Past the record cap a snapshot's entry may be among those not kept.
	if major >= 9 && !budget.recordsSpent {
		entries = append(entries, pnpmUnlisted(entries, snapshotKeys)...)
	}
	// A file of the setup document alone has no lockfile document's declarations.
	if documents == 1 && leadingMarker {
		directs, byKey = map[string]pnpmDeclared{}, map[string]pnpmDeclared{}
		setupDeclared = declared
	}
	setupMajor, _ := strconv.Atoi(strings.SplitN(setupDeclared, ".", 2)[0])
	result := pnpmResult(declared, major, entries, pnpmDeclarations{directs: directs, byKey: byKey},
		pnpmDeclarations{directs: setupDirects, byKey: setupByKey, declared: setupDeclared,
			major: setupMajor}, pnpmSnapshots{keys: snapshotKeys, late: latePatches,
			partial: snapshotsPartial})
	result.PnpmSnapshotsPartial = snapshotsPartial
	result.CommentLines = comments
	budget.mark(&result)
	return result
}

// pnpmUnlisted returns an empty entry for each package of the lockfile document that has a snapshot
// and no `packages:` entry, once however many peer variants it has, so it is counted as an entry of
// `{}` is. pnpm writes the entry for every snapshot, and gives a snapshot without one no resolution
// when it reads the file (convertToLockfileFile and convertToLockfileObject in
// lockfileFormatConverters.ts at v9.0.0, v9.15.9, v10.33.0 and v11.29.0), so only a file edited or
// merged by something else has one, and the package it names is on no row.
func pnpmUnlisted(entries []*pnpmEntry, snapshotKeys map[string][]string) []*pnpmEntry {
	listed := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !entry.setup {
			listed[pnpmSkipKey(entry.key)] = true
		}
	}
	var unlisted []*pnpmEntry
	for base := range snapshotKeys {
		if !listed[base] {
			unlisted = append(unlisted, &pnpmEntry{key: base, empty: true})
		}
	}
	return unlisted
}

// pnpmSetupRoot is a package the importer of the document before the lockfile declares, as
// `name@version`, with its dependency type.
type pnpmSetupRoot struct {
	key, dependencyType string
}

// pnpmSetupTypes gives each entry of the document before the lockfile the dependency type of the
// declared packages it is or that depend on it, through the dependencies its snapshots record. A
// package both a configuration dependency and pnpm reach is config, because it runs in the
// project's install. The walk visits each package once, so it is bounded by the edges kept.
func pnpmSetupTypes(entries []*pnpmEntry, roots []pnpmSetupRoot, edges map[string][]string) {
	if len(roots) == 0 {
		return
	}
	types := make(map[string]string)
	for _, dependencyType := range []string{dependencyTypeConfig, dependencyTypePackageManager} {
		var queue []string
		for _, root := range roots {
			if root.dependencyType == dependencyType && types[root.key] == "" {
				types[root.key] = dependencyType
				queue = append(queue, root.key)
			}
		}
		for len(queue) > 0 {
			key := queue[0]
			queue = queue[1:]
			for _, target := range edges[key] {
				if types[target] == "" {
					types[target] = dependencyType
					queue = append(queue, target)
				}
			}
		}
	}
	for _, entry := range entries {
		if entry.setup {
			entry.setupType = types[pnpmWithoutSuffix(entry.key)]
		}
	}
}

// pnpmPackageLine reads one line of the `packages:` section: a key at two spaces starts an entry,
// and its fields are at four. The caller's pnpmKeyStack has refused a repeated key. It reports
// yamlNestingRefused, which the caller reads as not modeled, for what else js-yaml refuses: a `:` with no explicit
// key before it, a line that starts with a character no node starts with
// (yamlNodeRefused), a plain value with another separator, and a refusal flowMap finds. Any other
// line outside the forms pnpm writes, such as a flow mapping on an explicit key's `:` line, a
// scalar under `packages:` or a resolution field with a flow collection value, is
// yamlNestingUnmodeled. explicitLine is the line of a `? key` whose `:` line has not been read,
// set here and cleared by that line.
func pnpmPackageLine(current **pnpmEntry, inResolution *bool, explicitLine *int, flush func(),
	flowKeys *pnpmFlowKeys, budget *recordBudget, number, indent int, trimmed string) yamlNestingVerdict {
	switch {
	case *explicitLine > 0:
		// js-yaml writes a key longer than 1,024 characters as `? key`, and on the next line `:`
		// alone or `: ` followed by the first field of its value, which writeBlockMapping writes
		// compact there (dumper.js in nodeca/js-yaml 4.1.0), with the other fields at four spaces.
		field, separated := cutSeparator(trimmed)
		if indent != 2 || !separated {
			// js-yaml reads a `? key` with no `:` line after it as a key with a null value.
			return yamlNestingUnmodeled
		}
		*explicitLine = 0
		// js-yaml writes an empty mapping as `{}` there, an entry with no fields, as `key: {}`
		// is. yamlExplicitValueRead leaves no other flow mapping here.
		if field == "{}" {
			(*current).started, (*current).empty = true, true
			return yamlNestingRead
		}
		if strings.HasPrefix(field, "{") {
			return yamlNestingUnmodeled
		}
		if field != "" {
			return pnpmPackageLine(current, inResolution, explicitLine, flush, flowKeys, budget,
				number, 4, field)
		}
	case indent == 2:
		if _, stray := cutSeparator(trimmed); stray {
			return yamlNestingRefused
		}
		key := strings.TrimPrefix(trimmed, "? ")
		if key == trimmed && !strings.HasSuffix(trimmed, ":") {
			// A key with its value on the line, such as `foo@1.0.0: {}`, ends the entry before it
			// and is an entry with no fields. A line with no colon names no key, and
			// the fields after it would otherwise be read into the entry before it. yamlNesting
			// refuses one after a key, so it is the first line, `packages:`'s scalar value.
			name, _, isPair := splitKeyValue(trimmed)
			if !isPair {
				return yamlNestingUnmodeled
			}
			flush()
			// pnpm writes an entry's value on its key's line only as `{}`, and js-yaml reads any
			// other, such as a flow mapping with a resolution, which the scanner does not.
			if _, raw, _ := splitKeyRaw(trimmed); strings.Trim(raw, " \t") != "{}" {
				return yamlNestingUnmodeled
			}
			*current = &pnpmEntry{key: name, started: true, empty: true}
			return yamlNestingRead
		}
		flush()
		if !doubleQuotedCloses(strings.TrimSuffix(key, ":")) {
			return yamlNestingRefused
		}
		*current = &pnpmEntry{key: unquote(strings.TrimSuffix(key, ":"))}
		if key != trimmed {
			*explicitLine = number
		}
	case *current == nil:
	case (*current).opaque:
		// The entry's value is in a form the scanner does not read, its lines nested as js-yaml
		// nests them by column (yamlNesting), so a line at four spaces may be a value's, not a
		// field's, and only what js-yaml refuses wherever it is is checked.
		if _, stray := cutSeparator(trimmed); stray || yamlNodeRefused(trimmed) {
			return yamlNestingRefused
		}
	case indent == 4:
		*inResolution, (*current).resolutionStarted = false, false
		key, value, isPair := splitKeyValue(trimmed)
		started := (*current).started
		(*current).started = true
		// js-yaml reads a scalar on the first line under an empty entry key as the entry's whole
		// value, which pnpm never writes, so it is not modeled. yamlNesting has already refused
		// one at that column after a field.
		if _, stray := cutSeparator(trimmed); !isPair && !stray && !started &&
			!yamlNodeRefused(trimmed) {
			(*current).valueUnmodeled, (*current).opaque = true, true
			return yamlNestingRead
		}
		// js-yaml refuses a line among an entry's fields that is not a key, a colon and a space or
		// the line's end, so `resolution` alone is not the start of a resolution mapping.
		// js-yaml refuses a `:` that starts a block mapping's line with no explicit key before it
		// ("incomplete explicit mapping pair" in readBlockMapping at 4.1.0).
		// js-yaml starts no key with `,`, `]`, `}`, `%`, `@` or a backtick, neither a plain
		// scalar nor a flow collection (readPlainScalar and composeNode at 4.1.0), so it refuses
		// such a line.
		if _, stray := cutSeparator(trimmed); stray || yamlNodeRefused(trimmed) {
			return yamlNestingRefused
		}
		if !isPair {
			return yamlNestingUnmodeled
		}
		(*current).fieldOpen = value == ""
		(*current).flagOpen, (*current).optionalOpen = false, false
		// pnpm writes each field's key in plain letters, so an entry with another may have an
		// `optional` pnpm reads as true.
		if !pnpmPlainField(trimmed) {
			(*current).maybeOptional = true
		}
		switch key {
		case "resolution":
			// A quoted or plain scalar or a flow sequence is no mapping, however its text reads
			// once decoded, and js-yaml reads it as the resolution, which pnpm never writes, so it
			// is not modeled. js-yaml refuses a plain one that holds a `:` before white space,
			// which would start a mapping on the key's line.
			_, raw, _ := splitKeyRaw(trimmed)
			// js-yaml reads a value after any number of spaces, as unquote does.
			if raw = strings.TrimLeft(raw, " \t"); raw != "" && raw[0] != '{' {
				if raw[0] != '[' && raw[0] != '"' && raw[0] != '\'' && yamlTextSeparated(raw) {
					return yamlNestingRefused
				}
				(*current).valueUnmodeled = true
				return yamlNestingRead
			}
			(*current).resolution = map[string]string{}
			if value == "" {
				*inResolution, (*current).resolutionLine = true, number
			} else if verdict := flowMap(value, (*current).resolution, flowKeys, budget); verdict != yamlNestingRead {
				return verdict
			}
		case "dev", "requiresBuild", "patched":
			// pnpm tests these for truth, so a value that is not a YAML boolean or null, such as
			// `true#note`, which js-yaml reads as a string, a quoted `'false'` or `[true]`, is not
			// modeled rather than read as false.
			_, raw, _ := splitKeyRaw(trimmed)
			flag, ok := yamlBoolean(raw)
			if !ok {
				(*current).valueUnmodeled = true
				return yamlNestingRead
			}
			(*current).flagOpen = (*current).fieldOpen
			switch key {
			case "dev":
				(*current).dev = flag
			case "requiresBuild":
				(*current).requiresBuild = flag
			default:
				(*current).patched = flag
			}
		case "optional":
			// pnpm writes `optional: true` only, so any value may be one it reads as true. Before
			// 9.0 the entry's dependency type is read from it, from a YAML boolean or null only,
			// so another value, such as `true#note`, which js-yaml reads and pnpm tests for truth
			// (lockfileToDepGraph.ts at v8.15.9), leaves the file unmodeled there (pnpmResult).
			_, raw, _ := splitKeyRaw(trimmed)
			flag, ok := yamlBoolean(raw)
			(*current).optional, (*current).optionalOpen = flag, (*current).fieldOpen
			if !ok {
				(*current).optionalLine = number
			}
			(*current).maybeOptional = true
		case "name", "version":
			// pnpm writes either on its key's line, so a value js-yaml reads from the lines below
			// an empty one is not modeled, as under a flag. js-yaml reads a plain `null`, `~`, a
			// boolean or a number as no string, which pnpm passes over for the key's name or
			// version (nameVerFromPkgSnapshot), so such a value is not modeled either.
			(*current).flagOpen = (*current).fieldOpen
			if _, raw, _ := splitKeyRaw(trimmed); strings.Trim(raw, " \t") != "" && !yamlScalarItem(raw) {
				(*current).valueUnmodeled = true
				return yamlNestingRead
			}
			if key == "name" {
				(*current).name = value
			} else {
				(*current).version = value
			}
		}
	case indent > 4 && (*current).flagOpen:
		// A block value under a flag, such as a mapping, is one pnpm reads as true, and one under
		// `name` or `version` is the value pnpm reads.
		(*current).valueUnmodeled = true
	case indent > 4 && (*current).optionalOpen:
		(*current).optionalOpen, (*current).optional, (*current).optionalLine = false, false, number
	case indent == 3 || indent > 4 && !(*current).fieldOpen:
		// pnpm writes an entry's fields at four spaces, and js-yaml reads the first line under
		// the key at any deeper column as the start of the entry's value: fields at that column,
		// a sequence or a scalar, none of which pnpm writes, so the entry is not modeled, and the
		// scan reads on. js-yaml refuses a line that starts with a `:` and no explicit key, or
		// with `,`, `]`, `}`, `%`, `@` or a backtick (readBlockMapping and readPlainScalar at
		// 4.1.0). yamlNesting has already refused or left unmodeled a line at such a column after
		// a field.
		if _, stray := cutSeparator(trimmed); stray || yamlNodeRefused(trimmed) {
			return yamlNestingRefused
		}
		(*current).started, (*current).valueUnmodeled, (*current).opaque = true, true, true
	case indent > 6 && *inResolution && (*current).variantsLine != 0:
		return pnpmVariantLine(*current, number, indent, trimmed)
	case indent > 4 && *inResolution:
		(*current).variantsLine = 0
		key, raw, isPair := splitKeyRaw(trimmed)
		raw = strings.TrimLeft(raw, " \t")
		// js-yaml reads a scalar or a sequence on the first line under `resolution:` as the
		// resolution, as it reads one on the key's line, which pnpm never writes, so it is not
		// modeled, and the scan reads on. A sequence item is one whatever it holds, `- a: 1`
		// included.
		dash := trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t")
		if _, stray := cutSeparator(trimmed); !(*current).resolutionStarted && (!isPair || dash) &&
			!stray && !yamlNodeRefused(trimmed) {
			*inResolution, (*current).valueUnmodeled = false, true
			return yamlNestingRead
		}
		// js-yaml refuses a `:` with no explicit key before it, a key or a value that starts with
		// a character no node starts with, and a plain value with another separator, a `:` before
		// white space or at its end, as in `a: b: c`, in a block mapping, as flowMapItem refuses it.
		if _, stray := cutSeparator(trimmed); stray || yamlNodeRefused(trimmed) || yamlNodeRefused(raw) {
			return yamlNestingRefused
		}
		if raw != "" && raw[0] != '"' && raw[0] != '\'' && raw[0] != '[' && raw[0] != '{' &&
			(strings.Contains(raw, ": ") || strings.Contains(raw, ":\t") ||
				strings.HasSuffix(strings.TrimRight(raw, " \t"), ":")) {
			return yamlNestingRefused
		}
		// pnpm 10.14 and later write the resolution of a runtime, `node@runtime:24.15.0`, as
		// `type: variations` and a `variants:` list of one download per platform (resolveNodeRuntime
		// in node.resolver, and the Bun and Deno resolvers, at v10.14.0), with the type first, as
		// sortKeysByPriority sorts the keys.
		if key == "variants" && raw == "" && indent == 6 && (*current).resolution["type"] == "variations" {
			(*current).variantsLine = number
			return yamlNestingRead
		}
		// pnpm writes each other field at six spaces with its scalar value on its line, so a line that
		// is not a key, a key or a value that is not a plain or quoted scalar, a field at another
		// column than six, which js-yaml reads at the column of the first (yamlNesting has refused
		// one at another column after it), or one with its value on the lines after it or none,
		// which js-yaml reads as null or that value, is one pnpm never writes, so the file is not
		// modeled. In a block mapping a `-` or `?` starts a plain scalar before anything but white
		// space (readPlainScalar), so `-,` is one, which yamlComplexStart, written for a flow
		// mapping, refuses.
		if !isPair || yamlComplexStart(trimmed) || raw != "" && yamlComplexStart(raw) ||
			indent != 6 || raw == "" || yamlPlainKeyTyped(trimmed, key) {
			return yamlNestingUnmodeled
		}
		(*current).resolutionStarted = true
		// js-yaml reads a plain `null`, `~`, a boolean or a number as no string, which pnpm
		// tests for truth, so `repo: null` names no git source.
		if pnpmResolutionKeys[key] && !yamlScalarItem(raw) {
			return yamlNestingUnmodeled
		}
		if pnpmResolutionKeys[key] {
			(*current).resolution[key] = unquote(raw)
		}
	}
	return yamlNestingRead
}

// pnpmVariantBlock is a block of a runtime's variant. The two a variant always has are bits, so
// one value holds which of them it has.
type pnpmVariantBlock int

const (
	pnpmVariantResolution pnpmVariantBlock = 1 << iota
	pnpmVariantTargets
	pnpmVariantBin
)

// variantWhole reports whether the variant last read has its resolution and its targets, each with
// a line below its key, as has a `bin:` with no value on its line.
func (entry *pnpmEntry) variantWhole() bool {
	return !entry.variantOpen && entry.variantKeys == pnpmVariantResolution|pnpmVariantTargets
}

// pnpmVariantLine checks one line under the `variants:` of a runtime's resolution against the form
// pnpm writes there (PlatformAssetResolution and BinaryResolution in lockfile/types at v10.33.0, and
// the Node, Bun and Deno resolvers at v10.14.0, v10.33.0 and v11.29.0): each item's dash at eight
// spaces and its `resolution` and `targets` at ten, the resolution's `archive`, `bin`, `integrity`,
// `prefix`, `type` and `url` at twelve, the commands of a `bin` block at fourteen, and each target's
// dash at twelve and its `cpu`, `os` and `libc` at fourteen.
//
// Each value is a string on its key's line, but `resolution:` and `targets:`, which every variant
// has, and a `bin:` of commands, each a block. A key at another column, or with no value, a null or
// a value of another type, is not modeled. A variant without another of these keys is read, and so
// is a key of a resolution or a target that is none of these, with any scalar, as a plain
// resolution's is. It keeps only whether a variant records an integrity, because each variant is
// another platform's download, and the file does not say which one an install takes. That is the
// `integrity` of the variant's own resolution, not a command of that name under `bin:`, and an empty
// string records none. The caller's yamlNesting and pnpmKeyStack check the nesting and the repeated
// keys, and parsePnpm checks the last variant once the file is read.
func pnpmVariantLine(current *pnpmEntry, number, indent int, trimmed string) yamlNestingVerdict {
	item, dash := yamlSequenceItem(trimmed)
	key, raw, isPair := splitKeyRaw(item)
	raw = strings.TrimLeft(raw, " \t")
	if _, stray := cutSeparator(item); stray || yamlNodeRefused(item) || yamlNodeRefused(raw) {
		return yamlNestingRefused
	}
	quoted := raw != "" && (raw[0] == '"' || raw[0] == '\'')
	if dash > 0 || !isPair || yamlComplexStart(item) || yamlPlainKeyTyped(item, key) || pnpmFlowValue(raw) ||
		raw != "" && !quoted && (yamlComplexStart(raw) || yamlTextSeparated(raw)) {
		return yamlNestingUnmodeled
	}
	starts, column := dash == 0, indent+len(trimmed)-len(item)
	first, open := current.variantsLine > 0, current.variantOpen
	current.variantsLine, current.variantOpen = -1, false
	switch {
	case column == 10 && !open && (starts && indent == 8 || !starts && !first):
		if starts {
			if !first && current.variantKeys != pnpmVariantResolution|pnpmVariantTargets {
				return yamlNestingUnmodeled
			}
			current.variantLine, current.variantKeys = number, 0
		}
		switch key {
		case "resolution":
			current.variantAt = pnpmVariantResolution
		case "targets":
			current.variantAt = pnpmVariantTargets
		default:
			return yamlNestingUnmodeled
		}
		current.variantKeys |= current.variantAt
		if current.variantOpen = raw == ""; !current.variantOpen {
			return yamlNestingUnmodeled
		}
		return yamlNestingRead
	case first:
		return yamlNestingUnmodeled
	case column == 12 && !starts && (current.variantAt == pnpmVariantResolution ||
		current.variantAt == pnpmVariantBin && !open):
		current.variantAt = pnpmVariantResolution
		switch key {
		case "bin":
			if raw == "" {
				current.variantAt, current.variantOpen = pnpmVariantBin, true
				return yamlNestingRead
			}
		case "archive", "integrity", "prefix", "type", "url":
		default:
			if raw != "" {
				return yamlNestingRead
			}
		}
	case column == 14 && !starts && current.variantAt == pnpmVariantBin:
	case column == 14 && current.variantAt == pnpmVariantTargets && (starts && indent == 12 || !starts && !open):
		if key != "cpu" && key != "os" && key != "libc" && raw != "" {
			return yamlNestingRead
		}
	default:
		return yamlNestingUnmodeled
	}
	if !yamlScalarItem(raw) {
		return yamlNestingUnmodeled
	}
	if key == "integrity" && current.variantAt == pnpmVariantResolution {
		current.variantIntegrity = current.variantIntegrity || unquote(raw) != ""
	}
	return yamlNestingRead
}

// yamlNodeRefused reports whether text starts with a character that starts no YAML node in a
// block collection, `,`, `]`, `}`, `%`, `@` or a backtick, which neither readPlainScalar nor a
// flow collection reads, so js-yaml refuses the line (composeNode at 4.1.0). pnpm-lock.yaml and
// .yarn-state.yml read such a line as not modeled, as they do every refusal but the few they
// model in full and read as malformed (yamlNestingMalformed): in pnpm-lock.yaml a tab in a block
// collection's indentation, an escape YAML does not define, and a key repeated in a mapping the
// scanner reads. Either withholds the same rows.
func yamlNodeRefused(text string) bool {
	return text != "" && strings.IndexByte(",]}%@`", text[0]) >= 0
}

// pnpmResult turns the scanned entries into a result. A package whose key names where it comes
// from, a git repository, a tarball URL or a directory, and whose entry records no semantic version
// is skipped without a count. A registry-qualified key, `<name>@<registryName>:<version>`, which
// pnpm 11.20 and later write for a package from a named registry, is a registry package at that
// version, apart from the same version from another registry. directs are the declarations by name
// and version, and byKey those by the package's key. An ordinary registry entry merges the two. An
// entry from git or a directory, or with a colon in its key, which names a source or a named
// registry, or before version 9 without a leading `/`, which names a host, matches only a
// declaration by its key, so a root declaration of a default-registry version does not make a
// tarball, git, directory or named-registry copy of that version direct. An entry of the document
// pnpm 11 writes before the lockfile matches only that document's declarations, setup, and any
// other entry only the lockfile's, project, and the collector then merges an artifact both
// documents list, which reports the lockfile document's lockfileVersion.
func pnpmResult(declared string, major int, entries []*pnpmEntry,
	project, setup pnpmDeclarations, snapshots pnpmSnapshots) parseResult {
	snapshotKeys := snapshots.keys
	gathered := newCollector(declared)
	// patchByBase is the patch hash of each version 9 `packages:` key's snapshots, found once per
	// key, because entries that share a key share its snapshots. peerPatches is the hash of each
	// key that a snapshot key names in a peer group, read once, for the first entry with no
	// snapshot of its own.
	patchByBase := make(map[string]string)
	var peerPatches map[string]string
	for _, entry := range entries {
		directs, byKey := project.directs, project.byKey
		// Each document is read with its own lockfileVersion and the rules that version has, as
		// pnpm 11 rewrites its setup document and keeps the lockfile document after it as it is
		// (writeEnvLockfile in envLockfile.ts), which can be one an earlier pnpm wrote.
		documentVersion, major := "", major
		if entry.setup {
			directs, byKey = setup.directs, setup.byKey
			documentVersion, major = setup.declared, setup.major
		}
		name, version := splitLockKey(entry.key)
		// A package that is not from the registry, or from a registry other than the default one,
		// writes its own name and version.
		if entry.name != "" {
			name = entry.name
		}
		if entry.version != "" {
			version = entry.version
		}
		local := entry.resolution["directory"] != "" || entry.resolution["type"] == "git" ||
			entry.resolution["repo"] != ""
		// Only a version from the key can be registry-qualified, as pnpm writes no `version` field
		// for a named-registry package, so a `version` field is listed as it is written or refused.
		registryName, qualified := "", false
		if entry.version == "" {
			registryName, qualified = pnpmRegistryQualified(version)
		}
		if qualified && !local {
			version = pnpmStripPeers(version[len(registryName)+1:], false)
		}
		// Before version 9, a key without a leading `/` names its host, as
		// `registry.npmmirror.com/foo/1.0.0` or `github.com/owner/repo/<commit>` do, for a package
		// from somewhere other than the registry its scope is configured with.
		keyed := strings.Contains(entry.key, ":") || (major < 9 && !strings.HasPrefix(entry.key, "/"))
		// pnpm writes a `resolution` in every entry (toLockfileDependency in updateLockfile.ts).
		// An entry of `{}` has none: pnpm 9 and later throw for it, and pnpm 7 and 8 keep the
		// package when it is already installed (lockfileToDepGraph.ts at v7.33.7 and v8.15.9), so
		// it is counted rather than left out without a finding, a tarball's or a git repository's
		// included. A directory's is skipped, as pnpm records no version for a directory.
		if entry.empty {
			if !pnpmDirectoryKey(entry.key) {
				gathered.drop()
			}
			continue
		}
		// pnpm writes a tarball's or a git repository's `version` only when its package.json has
		// one (toLockfileDependency at v9.15.9 and v10.33.0, shouldRecordVersion at v11.29.0), so
		// an entry with a resolution and no version is one pnpm writes, and is not counted.
		if (local || (keyed && !qualified)) && !versionRe.MatchString(version) {
			continue
		}
		found := candidate{name: name, version: version, kind: kindRemote,
			identity: entry.resolution["commit"], lockfileVersion: documentVersion}
		// Before version 9 a `packages:` key is a snapshot's dependency path, peer suffix included,
		// and from version 9 an entry's snapshots are those whose key without its suffix is the
		// entry's, which the result lists once by that key, so entries that share it do not each
		// copy the list. An entry whose snapshots the file does not list is compared by its key as
		// the file writes it.
		key := strings.TrimPrefix(entry.key, "/")
		switch snapshots := snapshotKeys[pnpmSkipKey(key)]; {
		case major < 9:
			found.pnpmKeys = []string{strings.Clone(pnpmSkippedPath(key, major))}
		case len(snapshots) > 0:
			found.pnpmSnapshotBases = []string{strings.Clone(pnpmSkipKey(key))}
		default:
			found.pnpmBases = []string{strings.Clone(key)}
		}
		if qualified && !local {
			found.identity = "registry:" + registryName
		}
		if major >= 9 && !entry.setup && peerPatches == nil &&
			len(snapshotKeys[pnpmSkipKey(key)]) == 0 {
			peerPatches = pnpmPeerPatches(snapshotKeys)
		}
		found.patch, found.patchUnknown = pnpmPatch(entry, key, major, snapshots, patchByBase,
			peerPatches)
		if len(directs) > 0 || len(byKey) > 0 {
			found.relationship = relationshipIndirect
			direct, declares := byKey[entry.key]
			// An ordinary registry key merges its declarations by key, such as an alias, with
			// those by name and version, each part by its own rank.
			if byVersion, found := directs[name+"\x00"+version]; found && !keyed && !local {
				if relationshipRank[byVersion.relationship] >
					relationshipRank[direct.relationship] {
					direct.relationship = byVersion.relationship
				}
				direct.dependencyType = declaredDependencyType(direct.dependencyType,
					byVersion.dependencyType)
				declares = true
			}
			if declares {
				found.relationship, found.dependencyType = direct.relationship, direct.dependencyType
			}
		}
		// A setup entry's own declaration and the walk through its document's snapshots are merged
		// by rank, so a pinned pnpm package a configuration dependency also reaches is config.
		found.dependencyType = declaredDependencyType(found.dependencyType, entry.setupType)
		// pnpm 5 to 8 write `dev: true` on a package only dev dependencies need, `dev: false` on
		// one only production dependencies need, and no dev key on one both need
		// (updateLockfile.ts), so the entry's own type is merged with what the importers declare:
		// a root dev dependency that a production dependency also needs is prod.
		if major < 9 {
			found.dependencyType = declaredDependencyType(found.dependencyType,
				npmDependencyType(entry.dev, entry.optional, false))
		}
		if major < 9 {
			found.installScript = installScriptNo
			if entry.requiresBuild {
				found.installScript = installScriptYes
			}
		}
		// A runtime's integrities are its variants', one for each platform's download, so the row
		// says one is recorded and gives none.
		found.integrity, found.checksumOnly = entry.resolution["integrity"], entry.variantIntegrity
		switch {
		case entry.resolution["type"] == "git" || entry.resolution["repo"] != "":
			found.resolved, found.kind = entry.resolution["repo"], kindGit
		case entry.resolution["directory"] != "":
			found.resolved, found.kind = "file:"+entry.resolution["directory"], kindLocal
		default:
			found.resolved = entry.resolution["tarball"]
			// pnpm 11.0.0 to 11.0.2 wrote a `file:` tarball's resolution with no `tarball`, and
			// pnpm's pkgSnapshotToResolution rebuilds it from the key's version part (pnpm PR
			// #11410), so that path is the location, as the `tarball` field would be. Those
			// versions wrote a git-hosted tarball the same way, and pnpm rebuilds no other
			// location: it takes such an entry as a registry package by its name and version
			// (pkgSnapshotToResolution at v11.29.0), so it has no location here either.
			if _, keyVersion := splitLockKey(pnpmWithoutSuffix(entry.key)); found.resolved == "" &&
				strings.HasPrefix(keyVersion, "file:") {
				found.resolved = keyVersion
			}
		}
		// pnpm writes the subdirectory of a repository a package comes from as the resolution's
		// `path`, in a git resolution and in a hosted repository's tarball one, and ends the
		// package's key with it (createGitHostedPkgId in pnpm's git-resolver), so two packages of
		// one repository and commit in different subdirectories are two artifacts.
		if subdirectory := entry.resolution["path"]; subdirectory != "" {
			if found.identity == "" && !validIntegrity(found.integrity) {
				found.identity = locationIdentity(found.resolved)
			}
			found.identity += "\x00path:" + subdirectory
		}
		gathered.add(found)
	}
	result := gathered.finish()
	if major >= 9 {
		result.PnpmSnapshots = snapshotKeys
	}
	return result
}

// pnpmPatch returns the patch of a `packages:` entry, keyed by a digest of its hash, and reports
// unknown when the file cannot say. pnpm appends `(patch_hash=<hash>)` to the dependency path of a
// patched package, before its peer groups (resolveDependencies.ts at v8.15.9, and "Package keys" in
// pnpm's docs/lockfile-format.md at v12.29.0): on a `packages:` key in version 6, and on each
// `snapshots:` key in version 9, whose `packages:` key has none. Version 5.x joins the hash to the
// key with `_`, like a peer suffix, so only `patched: true`, which pnpm 7 and 8 also write, marks
// it, and keys it. pnpm 9 writes only the hash. pnpm applies one patch to every copy of a name and
// version, so every snapshot of an entry agrees, and snapshots that do not, one hash against
// another or against none, leave the entry unknown with no hash, since the table cannot tell which
// copy pnpm installed. Snapshots past the record cap are not kept, but those of an entry with
// snapshots kept are still compared. A version 9 entry with no snapshot of its own is unknown
// when the cap was reached, since its snapshots may be among those not kept. Otherwise, when the
// file lists none for it, it takes the hash peer groups of other snapshot keys write for it, and
// is unknown without one, or when they name two, as nothing then says whether or how it is
// patched. pnpm's setup document has no patches, because pnpm installs configuration
// dependencies and its own version without reading patchedDependencies (installConfigDeps.ts and
// installPnpm.ts at v11.29.0), and its snapshots are not kept here. byBase caches the hash of each
// version 9 key's snapshots.
func pnpmPatch(entry *pnpmEntry, key string, major int, kept pnpmSnapshots,
	byBase, peerPatches map[string]string) (patch string, unknown bool) {
	base := pnpmSkipKey(key)
	hash := pnpmPatchHash(key[len(base):])
	// pnpm 11 installs a setup document's packages without a patch step (installConfigDeps.ts at
	// v11.29.0) and writes no patch mark there, so one there is withheld, as a hand edit whose
	// meaning the files do not settle.
	if entry.setup {
		return "", hash != "" || entry.patched
	}
	// pnpm 9 and 10 write version 9.0 and install on with a warning when a patch fails to apply
	// and pnpm allows it (`allowFailure: !strict` in build-modules at v9.15.9, and
	// ignorePatchFailures from v10.7.0), and the lockfile says neither, so a 9.0 hash keys the
	// row and leaves the patch unknown. pnpm 7 and 8, which write 5.x and 6.0, stop the install
	// when a patch fails (apply-patch at v8.15.9).
	if major >= 9 {
		snapshots := kept.keys[base]
		if len(snapshots) == 0 {
			// Past the cap the entry's own snapshots may be among those not kept.
			hash, found := peerPatches[base]
			if hash == pnpmPatchConflict || kept.partial {
				return "", true
			}
			return hash, !found || hash != ""
		}
		cached, seen := byBase[base]
		if !seen {
			first, named := pnpmRawPatchHash(snapshots[0][len(base):])
			cached = pnpmPatchIdentity(first)
			for _, full := range snapshots {
				raw, rawNamed := pnpmRawPatchHash(full[len(base):])
				if raw != first || rawNamed != named || (rawNamed && !pnpmHashUsable(raw)) {
					cached = pnpmPatchConflict
					break
				}
			}
			if late, seen := kept.late[base]; seen && late != cached {
				cached = pnpmPatchConflict
			}
			byBase[base] = cached
		}
		if cached == pnpmPatchConflict {
			return "", true
		}
		return cached, cached != ""
	}
	// pnpm 7 and 8 skip an optional dependency whose build, the patch included, fails
	// (buildDependency in build-modules at v7.33.7 and v8.15.9), so its patch is unknown.
	switch {
	case hash == pnpmPatchConflict:
		return "", true
	case hash != "":
		return hash, entry.maybeOptional
	case entry.patched:
		return "pnpm:patched", entry.maybeOptional
	}
	return "", false
}

// pnpmPeerPatches returns the digest of the patch hash of each key that a snapshot key names in a
// peer group, or pnpmPatchConflict for a key its groups name two hashes for, an empty one, or one
// in a place pnpm does not write it. A peer group is the peer's own dependency path, and pnpm
// writes a patch hash right after the package's name and version, before its peer groups
// (`${pkgIdWithPatchHash}${peersDirSuffix}` in resolvePeers.ts at v9.15.9), so in
// `b@1.0.0(a@1.0.0(patch_hash=abc)(c@1.0.0))` the hash is `a@1.0.0`'s and not `b@1.0.0`'s. A group
// with no hash says nothing, because pnpm writes a peer in a cycle as `<name>@<version>` without
// its hash (calculateDepPath). Each key is read once, left to right, with each open group on a
// stack, and a `)` with no group open ends the key. A hash counts for its group's key only when
// that group closes, so a group still open at the key's end makes its key's hash unknown. A
// group's key is its text before its first group, so the keys of one snapshot key do not overlap
// and the work is linear in its length. Each hash is digested once, at the end. A key with more
// than maxPeerGroupDepth groups open at once, which pnpm does not write, stops the read, and the
// result is empty, so every package that would take a hash from it reads patched NULL, and the
// stack stays bounded.
func pnpmPeerPatches(snapshotKeys map[string][]string) map[string]string {
	// A group's hash waits in it until it closes, and bad marks a hash pnpm does not write there.
	type group struct {
		start, firstChild int
		hash              string
		hashed, bad       bool
	}
	// The keys and hashes are slices of the kept snapshot keys, which outlive this map.
	patches := make(map[string]string)
	conflicts := make(map[string]bool)
	var opens []group
	record := func(full string, owned group) {
		owner := full[owned.start+1 : owned.firstChild]
		known, seen := patches[owner]
		switch {
		case owned.bad:
			patches[owner], conflicts[owner] = "", true
		case !seen:
			patches[owner] = owned.hash
		case known != owned.hash:
			conflicts[owner] = true
		}
	}
	for _, fulls := range snapshotKeys {
		for _, full := range fulls {
			opens = opens[:0]
			for index := 0; index < len(full); index++ {
				switch full[index] {
				case '(':
					if len(opens) > 0 && opens[len(opens)-1].firstChild < 0 {
						opens[len(opens)-1].firstChild = index
					}
					if len(opens) >= maxPeerGroupDepth {
						return map[string]string{}
					}
					opens = append(opens, group{start: index, firstChild: -1})
				case ')':
					if len(opens) == 0 {
						index = len(full)
						break
					}
					closed := opens[len(opens)-1]
					opens = opens[:len(opens)-1]
					if closed.hashed || closed.bad {
						record(full, closed)
					}
					hash, isHash := strings.CutPrefix(full[closed.start+1:index], "patch_hash=")
					if !isHash || len(opens) == 0 {
						continue
					}
					// A hash with a group inside it, an empty one or one after another group is
					// not one pnpm writes, and is not kept, so nested hashes cost no more than
					// the key.
					parent := &opens[len(opens)-1]
					if closed.firstChild >= 0 || hash == "" || parent.firstChild != closed.start {
						parent.bad = true
					} else {
						parent.hash, parent.hashed = hash, true
					}
				}
			}
			for _, open := range opens {
				if open.hashed || open.bad {
					open.bad = true
					record(full, open)
				}
			}
		}
	}
	for owner, hash := range patches {
		if conflicts[owner] {
			patches[owner] = pnpmPatchConflict
		} else {
			patches[owner] = pnpmPatchIdentity(hash)
		}
	}
	return patches
}

// maxPeerGroupDepth bounds the peer groups pnpmPeerPatches keeps open at once in one snapshot key,
// as maxFlowDepth bounds a flow collection's nesting. pnpm nests a peer's own peers inside its
// group, a few levels deep in practice.
const maxPeerGroupDepth = maxFlowDepth

// pnpmSnapshots are the lockfile document's snapshot keys kept, by the `packages:` key they belong
// to, the patch hashes of those past the cap for a key with snapshots kept, and whether any was
// past the cap.
type pnpmSnapshots struct {
	keys    map[string][]string
	late    map[string]string
	partial bool
}

// pnpmPatchConflict marks a key whose own snapshots name different patch hashes, a hash and none,
// or an empty hash, or whose peer groups name two hashes. It is never a digest, which
// locationIdentity writes as a hex string.
const pnpmPatchConflict = "\x00conflict"

// pnpmRawPatchHash returns the hash of a dependency path suffix that starts with
// `(patch_hash=<hash>)`, as a slice of it, or "" and false for a suffix with no such group. pnpm
// writes the hash as the first group and once (resolvePeers.ts at v9.15.9), so a `(patch_hash=`
// group at the top level after another group, a hash included, returns "" and true, which callers
// read as unknown.
func pnpmRawPatchHash(suffix string) (string, bool) {
	// One pass over the groups, tracking the depth, finds a hash group after the first, whether
	// the first is a hash or not.
	depth := 0
	for index := 0; index < len(suffix); index++ {
		switch suffix[index] {
		case '(':
			if depth == 0 && index > 0 && strings.HasPrefix(suffix[index:], "(patch_hash=") {
				return "", true
			}
			depth++
		case ')':
			depth = max(depth-1, 0)
		}
	}
	if hash, found := strings.CutPrefix(suffix, "(patch_hash="); found {
		hash, _, _ = strings.Cut(hash, ")")
		return hash, true
	}
	return "", false
}

// pnpmPatchIdentity returns a digest of a patch hash, or "" for none. The hash is as long as the
// file makes it, so a fixed-size digest of it keys the row, rather than a copy in every entry's
// key.
func pnpmPatchIdentity(hash string) string {
	if hash == "" {
		return ""
	}
	return locationIdentity("pnpm:" + hash)
}

// pnpmPatchHash returns a digest of the hash of a dependency path suffix that starts with
// `(patch_hash=<hash>)`, "" for any other, or pnpmPatchConflict for an empty hash, which pnpm
// never writes and which says neither that the package is patched nor that it is not.
func pnpmPatchHash(suffix string) string {
	hash, named := pnpmRawPatchHash(suffix)
	if named && !pnpmHashUsable(hash) {
		return pnpmPatchConflict
	}
	return pnpmPatchIdentity(hash)
}

// pnpmHashUsable reports whether a hash a dependency path names is one pnpm writes: not empty and
// with no group inside it. pnpm writes the hash as its digest of the patch file, which has no
// parenthesis.
func pnpmHashUsable(hash string) bool {
	return hash != "" && !strings.Contains(hash, "(")
}

// pnpmRegistryQualified reports whether a version from a `packages:` key is registry-qualified,
// such as `work:1.0.0`, and returns the registry name. The name is a word of letters, digits, `.`,
// `_` and `-`, and not a protocol pnpm writes for a source, and what follows the colon, without a
// peer suffix, is a semantic version.
func pnpmRegistryQualified(version string) (string, bool) {
	registryName, rest, found := strings.Cut(version, ":")
	if !found || !pnpmRegistryNameRe.MatchString(registryName) || pnpmSourceProtocols[registryName] {
		return "", false
	}
	return registryName, versionRe.MatchString(pnpmStripPeers(rest, false))
}

// pnpmWithoutSuffix removes the suffix pnpm appends to a dependency path: every balanced group at
// its end, such as the peers of `file:packages/lib(host@5.0.0)`, `work:1.0.0(react@18.2.0)` or
// `https://example.com/foo.tgz(b@1.0.0(c@1.0.0))`, a `(patch_hash=...)` group, or the hash pnpm
// writes for a long peer list. pnpm writes the `packages:` key with dependency-path's removeSuffix,
// which removes them all, and this scans from the end as its indexOfDepPathSuffix does, so a `(`
// earlier in a URL is kept. A value that is only groups, or whose groups do not balance, is
// returned unchanged.
func pnpmWithoutSuffix(value string) string {
	if !strings.HasSuffix(value, ")") {
		return value
	}
	open := 1
	for index := len(value) - 2; index >= 0; index-- {
		switch {
		case value[index] == '(':
			open--
		case value[index] == ')':
			open++
		case open == 0:
			return value[:index+1]
		}
	}
	return value
}

// pnpmSkipKey is a dependency path as .modules.yaml's skipped list and a `packages:` key are both
// compared: without a leading `/` and without its suffix.
func pnpmSkipKey(depPath string) string {
	return pnpmWithoutSuffix(strings.TrimPrefix(depPath, "/"))
}

// pnpmDirectoryKey reports whether a `packages:` or `snapshots:` key names a directory: a `link:`, or
// a `file:` whose path does not end as pnpm tells a tarball's, in .tgz, .tar.gz or .tar in any case
// (isFilename in local-resolver at v9.15.9 and v10.33.0). The key is `name@file:path` from version
// 9 and `file:path` before it.
func pnpmDirectoryKey(key string) bool {
	key = pnpmWithoutSuffix(key)
	location := key
	if !strings.HasPrefix(key, "file:") && !strings.HasPrefix(key, "link:") {
		_, location = splitLockKey(key)
	}
	return strings.HasPrefix(location, "link:") ||
		strings.HasPrefix(location, "file:") && !bunTarballEnding(location)
}

// pnpmSkippedPath is a `packages:` key before version 9, without its leading `/`, as pnpm names it in
// .modules.yaml's skipped list. pnpm 7 and 8 write a 6.0 key as `/foo@1.0.0` and keep it in memory,
// and in that list, as `/foo/1.0.0` (convertLockfileV6DepPathToV5DepPath in
// inlineSpecifiersLockfileConverters.ts at v8.15.9), so the `@` after the name is a `/` there. A
// key with no such `@`, such as a git repository's, is the same in both.
func pnpmSkippedPath(key string, major int) string {
	if major != 6 || strings.HasPrefix(key, "file:") {
		return key
	}
	// The name's own `@`, a scope's, follows the start or a host's slash.
	start := 1
	if scope := strings.Index("/"+key, "/@"); scope >= 0 {
		start = scope + 1
	}
	if start >= len(key) {
		return key
	}
	at := strings.IndexByte(key[start:], '@')
	if at < 0 || start+at > len(pnpmWithoutSuffix(key)) {
		return key
	}
	return key[:start+at] + "/" + key[start+at+1:]
}

// pnpmVersionValue reports whether an importer's value is a version, with or without a peer suffix,
// such as `1.0.0`, `1.0.0(react@18.2.0)` or, in a 5.x lockfile, `1.0.0_react@18.2.0`, rather than
// a value that names a package, such as an alias's `1password-cli@1.0.0`, `1.2.3-tools@2.0.0` or,
// in a 6.0 or later lockfile, `1.2.3_tools@2.0.0`, whose name can also start with a digit or with a
// version. The whole value without its peer suffix is a semantic version.
func pnpmVersionValue(value string, legacy bool) bool {
	return versionRe.MatchString(pnpmStripPeers(value, legacy))
}

// pnpmTopLevelRank is a top-level key's place in the order sortLockfileKeys writes, for the keys
// whose order the scan depends on, or 0: an importer or top-level dependency map, then
// `packages:`, then `snapshots:`, which as a key outside ROOT_KEYS comes after them all, between
// `ignoredOptionalDependencies:` and `time:` in lexical order
// (lockfile/fs/src/sortLockfileKeys.ts at v9.15.9 and v10.33.0, used by writeEnvLockfile for the
// setup document at v11.29.0, and lockfile/lockfile-file at v7.33.7 and v8.15.9). Every one of
// them puts lockfileVersion first.
func pnpmTopLevelRank(key string) int {
	switch {
	case key == "importers" || pnpmDependencyTypes[key+":"] != "":
		return 1
	case key == "packages":
		return 2
	case key == "snapshots":
		return 3
	}
	return 0
}

// pnpmLegacyVersion reports whether a lockfileVersion is a 5.x one, whose peer suffix starts with
// `_`. pnpm writes lockfileVersion as the first key of each document, and a value not yet read is
// taken as 5.x.
func pnpmLegacyVersion(declared string) bool {
	return declared == "" || strings.HasPrefix(declared, "5")
}

// pnpmRegistryNameRe and pnpmSourceProtocols decide what pnpmRegistryQualified takes for a
// registry name.
var (
	pnpmRegistryNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pnpmSourceProtocols = map[string]bool{"file": true, "link": true, "workspace": true,
		"git": true, "github": true, "gitlab": true, "bitbucket": true, "http": true,
		"https": true, "npm": true}
)

// splitKeyValue splits a `key: value` line, with the key possibly quoted, and reports whether
// there was a colon, which must be followed by a space, a tab or the line's end, as js-yaml
// requires after a block mapping's key. A quoted key ends at its closing quote, which quoteEnd
// finds, and one that does not close, or is not followed by the colon, is not a key. The key and
// the value are decoded as unquote decodes a value. A line that ends at the colon has an empty
// value.
func splitKeyValue(line string) (key, value string, ok bool) {
	key, raw, ok := splitKeyRaw(line)
	return key, unquote(raw), ok
}

// splitKeyRaw splits a line as splitKeyValue does, and returns the value as written, without the
// spaces and tabs before it. A colon in a comment does not separate a plain key.
func splitKeyRaw(line string) (key, raw string, ok bool) {
	if line != "" && (line[0] == '\'' || line[0] == '"') {
		end := quoteEnd(line)
		if end < 0 {
			return line, "", false
		}
		raw, ok = cutSeparator(strings.TrimLeft(line[end+1:], " \t"))
		return unquote(line[:end+1]), raw, ok
	}
	for index := 0; index < len(line); index++ {
		// A `#` at the start or after a space or a tab starts a comment, whose colons are text.
		if line[index] == '#' && (index == 0 || line[index-1] == ' ' || line[index-1] == '\t') {
			break
		}
		if line[index] != ':' {
			continue
		}
		// js-yaml trims the spaces and tabs that end a plain key.
		if raw, ok = cutSeparator(line[index:]); ok {
			return strings.TrimRight(line[:index], " \t"), raw, true
		}
	}
	return line, "", false
}

// cutSeparator reports whether text starts with a block mapping's separator, a colon followed by
// a space, a tab or the text's end, and returns what follows it without its spaces and tabs.
func cutSeparator(text string) (string, bool) {
	after, found := strings.CutPrefix(text, ":")
	if !found || (after != "" && after[0] != ' ' && after[0] != '\t') {
		return "", false
	}
	return strings.TrimLeft(after, " \t"), true
}

// doubleQuotedCloses reports whether a key that starts with a double quote closes at its end with
// only escapes js-yaml reads. Any other key is not checked here.
func doubleQuotedCloses(key string) bool {
	key = strings.Trim(key, " \t")
	return key == "" || key[0] != '"' || quoteEnd(key) == len(key)-1
}

// quoteEnd returns the index of the quote that closes the quoted scalar line starts with, or -1.
// In single quotes YAML writes a quote as two, and in double quotes a backslash starts an escape,
// which must be one YAML defines, as yamlEscapeLength reads, or the scalar is refused with -1.
func quoteEnd(line string) int {
	for index := 1; index < len(line); index++ {
		switch {
		case line[0] == '"' && line[index] == '\\':
			// js-yaml refuses an escape YAML does not define, as for a scalar that does not close.
			length, valid := yamlEscapeLength(line[index+1:])
			if !valid {
				return -1
			}
			index += length
		case line[index] != line[0]:
		case line[0] == '\'' && index+1 < len(line) && line[index+1] == '\'':
			index++
		default:
			return index
		}
	}
	return -1
}

// pnpmResolutionKeys are the resolution fields pnpmResult reads. No other field is kept, so a
// resolution's size does not grow with what a file writes into it.
var pnpmResolutionKeys = map[string]bool{"integrity": true, "tarball": true, "type": true,
	"repo": true, "directory": true, "commit": true, "path": true}

// flowMap reads `{key: value, key: value}` into into, which is how pnpm writes a resolution, and
// keeps the fields pnpmResolutionKeys names. A quoted value, such as a local tarball path
// containing ", ", is one value. It reports yamlNestingRefused for what js-yaml refuses: a
// repeated key, kept or not, compared decoded, a quoted scalar that does not close before the
// `}` or has text after it, an empty item before a comma, and an item flowMapItem refuses. It
// reports yamlNestingUnmodeled for a value that is not one mapping that opens with `{` and closes
// with `}`, for an item that is not a scalar key and a scalar value, which is all pnpm writes
// (see flowMapItem), and for a key yamlPlainKeyTyped refuses. into is nil for a mapping read
// only for those checks, and seen is the file's reusable key set.
func flowMap(text string, into map[string]string, seen *pnpmFlowKeys, budget *recordBudget) yamlNestingVerdict {
	text = strings.Trim(text, " \t")
	if !strings.HasPrefix(text, "{") || !strings.HasSuffix(text, "}") {
		return yamlNestingUnmodeled
	}
	text = text[1 : len(text)-1]
	if strings.Trim(text, " \t") == "" {
		return yamlNestingRead
	}
	// js-yaml refuses a repeated key in a flow mapping too, one this reader does not keep
	// included.
	seen.reset()
	for {
		item, rest, comma, verdict := flowMapItem(text)
		if verdict != yamlNestingRead {
			return verdict
		}
		item = strings.Trim(item, " \t")
		// js-yaml reads one comma after the last item, and refuses an empty item anywhere else,
		// `{,}` and `{a: 1,,}` included ("expected the node content").
		if item == "" {
			if comma {
				return yamlNestingRefused
			}
			return yamlNestingRead
		}
		key, raw, ok := flowMapPair(item)
		if !ok {
			return yamlNestingRefused
		}
		if yamlPlainKeyTyped(item, key) {
			return yamlNestingUnmodeled
		}
		if seen.repeated(key, budget) {
			return yamlNestingMalformed
		}
		// A resolution field that js-yaml reads as null, a boolean or a number, such as
		// `repo: null`, is one pnpm tests for truth (pkgSnapshotToResolution), so it is not
		// modeled rather than read as its text. A key with no value is read as empty, which is
		// no value here either. A mapping read only for its checks keeps no field, so a key of
		// that name in it, as in `engines: {type: true}`, is any other key there.
		if into != nil && pnpmResolutionKeys[key] && raw != "" && !yamlScalarItem(raw) {
			return yamlNestingUnmodeled
		}
		if into != nil && pnpmResolutionKeys[key] {
			into[key] = unquote(raw)
		}
		if !comma {
			return yamlNestingRead
		}
		text = rest
	}
}

// yamlPlainKeyTyped reports whether a mapping key, decoded as key from written, the text it
// starts, is plain and one yamlKeyResolves says js-yaml's default schema reads as another type
// than a string, such as `16` and `0x10`, which js-yaml keys alike as "16" (storeMappingPair at
// 4.1.0), or the merge key `<<`. js-yaml's dump quotes a string that would resolve so, which is
// how pnpm writes one, so the scanner does not decide whether two such spellings repeat a key.
func yamlPlainKeyTyped(written, key string) bool {
	return written != "" && written[0] != '"' && written[0] != '\'' && yamlKeyResolves(key)
}

// pnpmGroupsUnbalanced reports whether a lockfile key has a `)` that closes no `(`, or a `(` that
// does not close.
func pnpmGroupsUnbalanced(key string) bool {
	depth := 0
	for index := 0; index < len(key); index++ {
		switch key[index] {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return true
			}
		}
	}
	return depth != 0
}

// yamlFlowKey reports whether text starts with a flow collection that closes before a `:` and a
// space, a tab or the text's end, a complex key js-yaml reads in a compact mapping after a dash
// or an explicit value's `:`. Only the first yamlFlowKeyTries such colons after a `]` or `}` are
// tried, each by yamlFlowCloses, so a long line costs a bounded number of passes, and a line
// with more is taken as a key.
func yamlFlowKey(text string) bool {
	if text == "" || text[0] != '[' && text[0] != '{' {
		return false
	}
	tries := 0
	for index := 1; index < len(text) && tries < yamlFlowKeyTries; index++ {
		if text[index] != ':' || index+1 < len(text) && text[index+1] != ' ' && text[index+1] != '\t' {
			continue
		}
		key := strings.TrimRight(text[:index], " \t")
		if last := key[len(key)-1]; last != ']' && last != '}' {
			continue
		}
		if tries++; yamlFlowCloses(key) {
			return true
		}
	}
	// Past yamlFlowKeyTries colons the line may still be a flow key js-yaml reads, so it is taken
	// as one, which leaves it unmodeled rather than malformed.
	return tries >= yamlFlowKeyTries
}

// yamlFlowKeyTries bounds the colons yamlFlowKey tries.
const yamlFlowKeyTries = 64

// yamlComplexStart reports whether text, where a key or a value starts, opens something other
// than a plain or quoted scalar: a collection, an anchor, alias or tag, a block scalar, an
// indicator no plain scalar starts with, or an explicit key or a sequence item, a `?` or `-`
// before white space, a flow indicator or the end. js-yaml reads an explicit `? tarball` key,
// and a `[tarball]` key as "tarball" (storeMappingPair keys by String(keyNode) at 4.1.0), and
// strips an anchor, an alias's name or a tag, whose names run to white space or a flow
// indicator, `#` and quotes included. pnpm writes none of them in a
// resolution, and read as text each could hide or invent a field.
func yamlComplexStart(text string) bool {
	if text == "" {
		return false
	}
	// `|` and `>` start a block scalar, which a flow collection can't hold, and `%`, `@` and
	// a backtick no plain scalar (readPlainScalar).
	if strings.IndexByte("[]{}&*!|>%@`", text[0]) >= 0 {
		return true
	}
	return (text[0] == '?' || text[0] == '-') &&
		(len(text) == 1 || strings.IndexByte(" \t,[]{}", text[1]) >= 0)
}

// flowMapItem returns a flow mapping's text up to its first `,` outside a quoted scalar, which
// ends an item whatever follows it (readFlowCollection), and the text after it, with comma set
// when it found one. A quote opens a scalar only where one starts. verdict is yamlNestingRefused
// for a quoted scalar that does not close or has an escape YAML does not define, for a key or a
// value that starts with `]`, `}`, `|`, `>`, `%`, `@`, a backtick or a `-` yamlComplexStart
// refuses, none of which starts a node in a flow collection (readPlainScalar and composeNode at
// 4.1.0), for a `[`, `{`, `]` or `}` inside a plain scalar, which ends it where
// readFlowCollection wants a comma, and for a second separator. It is yamlNestingUnmodeled for a
// nested collection, an anchor, alias or tag, or an explicit `?` key, which js-yaml reads and
// pnpm never writes, so only a flat list of scalar keys and values is read, with no nesting to
// track.
func flowMapItem(text string) (item, rest string, comma bool, verdict yamlNestingVerdict) {
	var quote byte
	start, node, separated := true, false, false
	for index := 0; index < len(text); index++ {
		char := text[index]
		wasNode := node
		node = false
		switch {
		case quote == '"' && char == '\\':
			length, valid := yamlEscapeLength(text[index+1:])
			if !valid {
				return "", "", false, yamlNestingMalformed
			}
			index += length
		case quote == '\'' && char == '\'' && index+1 < len(text) && text[index+1] == '\'':
			index++
		case quote != 0:
			if char == quote {
				quote, node = 0, true
			}
		case char == ' ' || char == '\t':
			node = wasNode
		case start && strings.IndexByte("[{&*!?", char) >= 0 && yamlComplexStart(text[index:]):
			return "", "", false, yamlNestingUnmodeled
		case start && yamlComplexStart(text[index:]), strings.IndexByte("[]{}", char) >= 0:
			return "", "", false, yamlNestingRefused
		case start && (char == '"' || char == '\''):
			quote, start = char, false
		case char == ',':
			return text[:index], text[index+1:], true, yamlNestingRead
		case char == ':' && (wasNode || index+1 == len(text) ||
			strings.IndexByte(" \t,", text[index+1]) >= 0):
			// A second separator in one item, as in `a: b: c` or `k: 'v':'w'`, is refused, as
			// js-yaml refuses it ("missed comma between flow collection entries").
			if separated {
				return "", "", false, yamlNestingRefused
			}
			start, separated = true, true
		default:
			start = false
		}
	}
	if quote != 0 {
		return "", "", false, yamlNestingRefused
	}
	return text, "", false, yamlNestingRead
}

// flowMapPair splits a flow mapping's non-empty item into its key and its value as written: a
// quoted key at its closing quote and a `:` after any spaces, with or without a space after the
// `:`, and a plain one at the first `:` before white space, a flow indicator or the item's end. A
// key with no `:`, which js-yaml reads as a member with a null value, has an empty value. ok is
// false for a quoted value with text after its closing quote.
func flowMapPair(item string) (key, raw string, ok bool) {
	if item == "" {
		return "", "", false
	}
	if item[0] == '"' || item[0] == '\'' {
		end := quoteEnd(item)
		if end < 0 {
			return "", "", false
		}
		after := strings.TrimLeft(item[end+1:], " \t")
		if after == "" {
			return unquote(item[:end+1]), "", true
		}
		if after[0] != ':' {
			return "", "", false
		}
		raw = strings.Trim(after[1:], " \t")
		return unquote(item[:end+1]), raw, flowValueEnds(raw)
	}
	for index := 0; index < len(item); index++ {
		if item[index] == ':' && (index+1 == len(item) ||
			strings.IndexByte(" \t,[]{}", item[index+1]) >= 0) {
			raw = strings.Trim(item[index+1:], " \t")
			return strings.TrimRight(item[:index], " \t"), raw, flowValueEnds(raw)
		}
	}
	return item, "", true
}

// flowValueEnds reports whether a flow item's value, when quoted, ends at its closing quote, as
// js-yaml requires before the next item.
func flowValueEnds(raw string) bool {
	return raw == "" || raw[0] != '"' && raw[0] != '\'' || quoteEnd(raw) == len(raw)-1
}

// cutFlowItem returns the text before the first ", " that is outside a quoted scalar, and the text
// after it. A quote opens a scalar only where a key or a value starts, at the start of the text or
// after ": ", so a plain value such as `file:it's.tgz` is not read as quoted. Inside single quotes
// YAML writes a quote as two, and inside double quotes a backslash starts an escape, and one
// YAML does not define, which js-yaml refuses, leaves the scalar open.
func cutFlowItem(text string) (item, rest string) {
	item, rest, _ = scanFlowItem(text)
	return item, rest
}

// scanFlowItem is cutFlowItem, and also reports whether a quoted scalar is still open at the end
// of the text.
func scanFlowItem(text string) (item, rest string, open bool) {
	var quote byte
	scalarStart := true
	for index := 0; index < len(text); index++ {
		char := text[index]
		switch {
		case quote == '"' && char == '\\':
			// An escape js-yaml refuses leaves the scalar open, which callers refuse.
			length, valid := yamlEscapeLength(text[index+1:])
			if !valid {
				return text, "", true
			}
			index += length
		case quote == '\'' && char == '\'' && index+1 < len(text) && text[index+1] == '\'':
			index++
		case quote != 0:
			if char == quote {
				quote = 0
			}
		case char == ' ':
		case scalarStart && (char == '"' || char == '\''):
			quote, scalarStart = char, false
		case strings.HasPrefix(text[index:], ", "):
			return text[:index], text[index+2:], false
		case strings.HasPrefix(text[index:], ": "):
			scalarStart = true
			index++
		default:
			scalarStart = false
		}
	}
	return text, "", quote != 0
}

// splitLockKey parses the key of a `packages:` entry in each form pnpm writes:
//
//	version 9:  name@version, @scope/name@version
//	version 6:  /name@version, /@scope/name@version
//	version 5:  /name/version, /@scope/name/version
//
// After the scope's own slash, whichever of '@' and '/' comes first separates the version, and a
// peer annotation after the version is removed: after `(` in each form, and also after `_` in
// version 5's, the only one pnpm writes a `_` suffix in, so `foo@1.0.0-alpha_1` keeps its version.
func splitLockKey(key string) (name, version string) {
	key = strings.TrimPrefix(key, "/")
	prefix, rest := 0, key
	if strings.HasPrefix(key, "@") {
		slash := strings.IndexByte(key, '/')
		if slash < 0 {
			return key, ""
		}
		prefix, rest = slash+1, key[slash+1:]
	}
	at, slash := strings.IndexByte(rest, '@'), strings.IndexByte(rest, '/')
	separator := min(at, slash)
	if at < 0 || slash < 0 {
		separator = max(at, slash)
	}
	if separator < 0 {
		return key, ""
	}
	version = key[prefix+separator+1:]
	if version != "" && version[0] >= '0' && version[0] <= '9' {
		version = pnpmStripPeers(version, rest[separator] == '/')
	}
	return key[:prefix+separator], version
}

// pnpmStripPeers removes the peer annotations pnpm appends to a version: `1.2.3(react@18.0.0)`,
// and with legacy, for a 5.x lockfile, also the older `1.2.3_react@18.0.0`.
func pnpmStripPeers(version string, legacy bool) string {
	separators := "("
	if legacy {
		separators = "(_"
	}
	if index := strings.IndexAny(version, separators); index >= 0 {
		return version[:index]
	}
	return version
}

// pnpmEmptyValue reports whether a snapshot's value on its key's line, with any comment, is
// empty, with its fields on the lines after it, or `{}`, the two forms pnpm writes.
func pnpmEmptyValue(value string) bool {
	if comment := yamlCommentStart(value); comment >= 0 {
		value = value[:comment]
	}
	value = strings.TrimRight(value, " \t")
	return value == "" || value == "{}"
}

// pnpmMapValueRead reports whether a key line's value is one of the forms pnpm writes for a
// mapping the scanner reads below its key: none, `{}` for an empty one, or a null.
func pnpmMapValueRead(line string) bool {
	_, raw, _ := splitKeyRaw(line)
	raw = strings.Trim(raw, " \t")
	return raw == "" || raw == "{}" || yamlNullScalar(raw)
}

// pnpmFlowValue reports whether a value as written starts a flow collection.
func pnpmFlowValue(raw string) bool {
	raw = strings.TrimLeft(raw, " \t")
	return raw != "" && (raw[0] == '[' || raw[0] == '{')
}

// yamlBlockAfterTab reports whether a line's content after the tab in its indentation starts a
// block collection, a sequence item, an explicit key or value, or a plain key with its `:`, which
// js-yaml 4.1.0 never reads after a tab there (readBlockSequence and readBlockMapping), so the
// line is refused for the tab wherever it is.
func yamlBlockAfterTab(content string) bool {
	if content == "" {
		return false
	}
	if strings.IndexByte("-?:", content[0]) >= 0 && (len(content) == 1 || content[1] == ' ' ||
		content[1] == '\t') {
		return true
	}
	return strings.IndexByte(`"'[{`, content[0]) < 0 && yamlTextSeparated(content)
}

// pnpmDependencyUnmodeled reports whether a line of a package's or a snapshot's dependency map,
// in either document, is in a form pnpm's writer never emits there: a line with no key, a sequence
// item, a dependency with no value on its line, whose version js-yaml reads as null or from the
// lines below it, or a value that is not a plain or quoted string, such as a null, `1.0`, `true`
// or a flow collection. pnpm writes each one as `name: version`, with the version a string, and
// its lockfile walker passes the value to refToRelative, which calls its startsWith
// (lockfile/walker at v9.15.9 and v10.33.0), so pnpm throws for any other value.
func pnpmDependencyUnmodeled(trimmed string) bool {
	_, raw, separated := splitKeyRaw(trimmed)
	_, dash := yamlSequenceItem(trimmed)
	return !separated || dash >= 0 || trimmed == "-" || !yamlScalarItem(strings.Trim(raw, " \t"))
}

// pnpmChildOffColumn reports whether the first line of a key's value, at column indent, whose key
// is at column parent, is at another column than pnpm writes there, in a section whose entries
// the scanner reads. dependencies is set inside an importer's dependency map or a setup snapshot's
// dependency map, and field inside a dependency that has its fields below it.
func pnpmChildOffColumn(section string, parent, indent int, dependencies, field bool) bool {
	switch {
	case parent == 0:
		switch section {
		case "packages", "snapshots", "importers", "toplevel", "patchedDependencies":
			return indent != 2
		}
	case section == "importers" && parent == 2:
		return indent != 4
	case section == "importers" && parent == 4 && dependencies:
		return indent != 6
	case section == "importers" && parent == 6 && field:
		return indent != 8
	case section == "toplevel" && parent == 2 && field:
		return indent != 4
	case section == "snapshots" && parent == 4 && dependencies:
		return indent != 6
	}
	return false
}

// pnpmPlainField reports whether a field line's key is plain ASCII letters followed by its colon,
// as pnpm writes each field's name, so a quoted, escaped or explicit key is not one.
func pnpmPlainField(trimmed string) bool {
	end := strings.IndexByte(trimmed, ':')
	if end <= 0 {
		return false
	}
	for _, character := range trimmed[:end] {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

// yamlKeyResolves reports whether a plain mapping key is one js-yaml's default schema reads as
// another type than a string: a null, a boolean, an integer, a float or a timestamp, the plain
// scalars yamlNonStringRe matches that do not end in `_` (bool.js, int.js, float.js and
// timestamp.js in lib/type at 4.1.0), or the merge key `<<`. js-yaml keys a mapping by the String
// of the value (storeMappingPair), so two spellings of such a key, such as `16` and `0x10`, or
// `2020-01-01` and `2020-01-01T00:00:00Z`, are one key, and `<<` merges a mapping in place of a
// key. A key such as `1_`, `0x`, `0b2` or `1.2_` is a string, as a quoted one is.
func yamlKeyResolves(key string) bool {
	switch key {
	case "", "~", "null", "Null", "NULL", "<<":
		return true
	}
	return yamlNonStringRe.MatchString(key) && !strings.HasSuffix(key, "_")
}

// pnpmVersionCommented reports whether a declared version has a `#` that is not in a URL's
// fragment, as in `1.0.0#note`, which js-yaml reads as part of a plain scalar, as it ends one at a
// `#` only after white space (readPlainScalar). Such a version names no package pnpm writes, and
// read as written it would name none here, so a declaration would be lost. pnpm writes a `link:`
// or `file:` path as it is (fromLocal in parseBareSpecifier.ts at v10.33.0, parsePref.ts at
// v9.15.9), so a `#` in one is part of a directory's name and is kept. pnpm 3 to 8 write a tarball's
// URL without its scheme, `registry.yarnpkg.com/a/-/a-1.0.0.tgz#<hash>`, and later ones of them
// with an `@` first (tarball-resolver at v3.0.0 and v8.15.9), so a `#` after a host and a path is
// in a fragment too.
func pnpmVersionCommented(value string) bool {
	hash := strings.IndexByte(value, '#')
	return hash >= 0 && !strings.Contains(value[:hash], "://") && !pnpmTarballRe.MatchString(value[:hash]) &&
		!strings.Contains(value[:hash], "link:") && !strings.Contains(value[:hash], "file:")
}

// pnpmTarballRe matches the start of a tarball's dependency path as pnpm 3 to 8 write it: an `@` or
// nothing, a host with a dot or a port, whose `:` is written `+`, and a path.
var pnpmTarballRe = regexp.MustCompile(`^@?[A-Za-z0-9-]+([.:+][A-Za-z0-9-]+)+/`)

// yamlSequenceItem returns a line's text after its leading sequence indicators, a `-` before a
// space or a tab, and the offset of the last one in the line, or -1 when it has none.
func yamlSequenceItem(trimmed string) (item string, dash int) {
	item, dash = trimmed, -1
	for len(item) > 1 && item[0] == '-' && (item[1] == ' ' || item[1] == '\t') {
		dash = len(trimmed) - len(item)
		item = strings.TrimLeft(item[2:], " \t")
	}
	return item, dash
}

// pnpmBlockRead reports whether the scanner reads the value of a key in section at indent, where
// a block scalar's header would be read as the value: a top-level key it reads, an importer, a
// dependency map, a declared dependency's version, a package's or a snapshot's key, a field of
// an entry it reads, a resolution's field, a snapshot's dependency, and anything in
// patchedDependencies. inDeps reports a dependency map open in importers or at the top level,
// where version 5 and 6 write the project's maps two levels further out.
func pnpmBlockRead(section, key string, indent int, inDeps, inResolution,
	inSnapshotDeps bool) bool {
	if section == "toplevel" && indent > 0 {
		indent += 4
	}
	switch {
	case indent == 0:
		return key == "lockfileVersion" || key == "importers" || key == "packages" ||
			key == "snapshots" || key == "patchedDependencies" || pnpmDependencyTypes[key+":"] != ""
	case section == "patchedDependencies":
		return true
	case section == "importers" || section == "toplevel":
		return indent == 2 || indent == 4 && (pnpmDependencyTypes[key+":"] != "" ||
			pnpmSetupDependencyTypes[key+":"] != "") || indent == 6 && inDeps ||
			indent > 6 && inDeps && key == "version"
	case section == "packages":
		return indent <= 2 || indent == 4 && pnpmEntryFields[key] || indent > 4 && inResolution
	case section == "snapshots":
		return indent <= 2 || indent == 4 && (key == "optional" || key == "dependencies" ||
			key == "optionalDependencies") || indent > 4 && inSnapshotDeps
	}
	return false
}

// yamlLineCloses reports whether a YAML line's quoted scalars and flow collections close on it,
// as yamlLineVerdict reads it, which is all Berry's yarn.lock scanner reads.
func yamlLineCloses(trimmed string) bool {
	return yamlLineVerdict(trimmed) == yamlNestingRead
}

// yamlLineVerdict reads whether a YAML line's quoted scalars and flow collections close on it,
// as pnpm and Yarn always write them, so no line starts inside one, where the comment cut would
// misread it: a quoted key, after any list, explicit key or explicit value indicators, and a
// value after any anchors and tags, which is a quoted scalar that closes with only escapes
// js-yaml reads, a flow collection that closes as yamlFlowVerdict reads it, a block scalar's
// header after a key or an indicator, or a plain scalar, which cannot start with `|` or `>`. It
// is yamlNestingRefused only for what js-yaml refuses on the line whatever follows it: an escape
// YAML does not define, text after a quoted scalar or a flow collection closes, a closer of the
// wrong kind, or a block scalar header with other text. A quoted scalar or flow collection
// still open at the line's end, which js-yaml reads on over the next lines, a block scalar's
// header on a line of its own below its key, which js-yaml reads as the key's value, and an
// explicit key that is empty, a block scalar, a flow collection or another node, which
// js-yaml writes only as one plain or quoted scalar (writeBlockMapping in dumper.js at 4.1.0),
// are yamlNestingUnmodeled.
func yamlLineVerdict(trimmed string) yamlNestingVerdict {
	return yamlLineScan(trimmed, false)
}

// yamlLineVerdictV4 is yamlLineVerdict for a file js-yaml 4.1.0 reads, which also refuses an
// empty flow collection entry before a comma (yamlFlowScan).
func yamlLineVerdictV4(trimmed string) yamlNestingVerdict {
	return yamlLineScan(trimmed, true)
}

func yamlLineScan(trimmed string, emptyRefused bool) yamlNestingVerdict {
	verdict, _ := yamlLineScanDepth(trimmed, emptyRefused)
	return verdict
}

// yamlLineScanDepth is yamlLineScan, and whole is set with yamlNestingUnmodeled when every node
// on the line closes on it, so js-yaml reads the line in a form the scanner does not follow, as
// yamlFlowScanDepth says, or a block scalar's header on a line of its own below its key.
func yamlLineScanDepth(trimmed string, emptyRefused bool) (verdict yamlNestingVerdict, whole bool) {
	if trimmed == "?" {
		return yamlNestingUnmodeled, false
	}
	indicated := false
	for len(trimmed) > 1 && strings.IndexByte("-?:", trimmed[0]) >= 0 &&
		(trimmed[1] == ' ' || trimmed[1] == '\t') {
		explicit := trimmed[0] == '?'
		trimmed, indicated = strings.TrimLeft(trimmed[2:], " \t"), true
		if explicit && (trimmed == "" || strings.IndexByte("|>[{", trimmed[0]) >= 0 ||
			trimmed == "-" || trimmed == "?" || trimmed == ":" ||
			len(trimmed) > 1 && strings.IndexByte("-?:", trimmed[0]) >= 0 &&
				(trimmed[1] == ' ' || trimmed[1] == '\t')) {
			return yamlNestingUnmodeled, false
		}
	}
	trimmed = yamlSkipProperties(trimmed)
	if !indicated && trimmed != "" && (trimmed[0] == '|' || trimmed[0] == '>') {
		_, header := yamlBlockHeader(strings.TrimRight(trimmed, " \t"))
		return yamlNestingUnmodeled, header
	}
	// No node starts with `,`, `]`, `}`, `%`, `@` or a backtick (yamlNodeRefused), a key, a
	// sequence item or an explicit key's or value's node included, so js-yaml refuses the line.
	if yamlNodeRefused(trimmed) {
		return yamlNestingRefused, false
	}
	if trimmed != "" && (trimmed[0] == '"' || trimmed[0] == '\'') && quoteEnd(trimmed) < 0 {
		return yamlQuotedVerdict(trimmed), false
	}
	// A flow collection that starts the line, a list item or a key such as `{a: 1}: b`, closes
	// on it too, read whole, as a `: ` inside it is no key's. A `:` after it makes it a complex
	// key, which js-yaml reads.
	if trimmed != "" && (trimmed[0] == '[' || trimmed[0] == '{') {
		return yamlFlowScanDepth(strings.TrimRight(trimmed, " \t"), true, emptyRefused)
	}
	_, raw, separated := splitKeyRaw(trimmed)
	if !separated {
		// A line that is not a key and a value, such as a list item or an explicit value line,
		// is checked whole.
		raw = trimmed
	}
	raw = strings.TrimRight(yamlSkipProperties(raw), " \t")
	switch {
	case raw == "":
		return yamlNestingRead, false
	case yamlNodeRefused(raw):
		// A key's value starts no node either.
		return yamlNestingRefused, false
	case raw[0] == '"' || raw[0] == '\'':
		return yamlQuotedVerdict(raw), false
	case raw[0] == '[' || raw[0] == '{':
		// Text after a flow collection closes, such as a no-break space, which js-yaml does not
		// take as white space, is refused.
		return yamlFlowScanDepth(raw, false, emptyRefused)
	case raw[0] == '|' || raw[0] == '>':
		if _, block := yamlBlockHeader(raw); !block {
			return yamlNestingRefused, false
		}
	}
	return yamlNestingRead, false
}

// yamlQuotedVerdict reads a quoted scalar at the start of text as yarnQuotedScalar does: read when
// it closes with nothing after it, refused for an escape YAML does not define or text after it,
// and unmodeled when it is still open at the text's end, a double-quoted one ending in a `\`
// included, as js-yaml reads such a scalar on over the next lines (readSingleQuotedScalar and
// readDoubleQuotedScalar at 4.1.0).
func yamlQuotedVerdict(text string) yamlNestingVerdict {
	quote := text[0]
	for index := 1; index < len(text); index++ {
		switch {
		case quote == '"' && text[index] == '\\' && index+1 == len(text):
			return yamlNestingUnmodeled
		case quote == '"' && text[index] == '\\':
			length, valid := yamlEscapeLength(text[index+1:])
			if !valid {
				return yamlNestingMalformed
			}
			index += length
		case text[index] != quote:
		case quote == '\'' && index+1 < len(text) && text[index+1] == '\'':
			index++
		case strings.Trim(text[index+1:], " \t") == "":
			return yamlNestingRead
		default:
			return yamlNestingRefused
		}
	}
	return yamlNestingUnmodeled
}

// yamlSkipProperties returns a node's text after its anchors and tags and the white space after
// each: an anchor's name runs to white space or a flow indicator (readAnchorProperty), a verbatim
// tag to its `>` and any other tag to white space (readTagProperty).
func yamlSkipProperties(raw string) string {
	for raw != "" && (raw[0] == '&' || raw[0] == '!') {
		stop := " \t"
		switch {
		case raw[0] == '&':
			stop = " \t,[]{}"
		case len(raw) > 1 && raw[1] == '<':
			stop = ">"
		}
		end := 1
		for end < len(raw) && strings.IndexByte(stop, raw[end]) < 0 {
			end++
		}
		if stop == ">" && end < len(raw) {
			end++
		}
		raw = strings.TrimLeft(raw[end:], " \t")
	}
	return raw
}

// yamlMarkerLine reports whether a line is a document marker, `---` or `...`, alone or followed by
// spaces or tabs and a comment, as readDocument skips them with skipSeparationSpace.
func yamlMarkerLine(trimmed, marker string) bool {
	rest, found := strings.CutPrefix(trimmed, marker)
	if !found || rest == "" {
		return found
	}
	// readDocument skips separation after a leading `---` whatever follows it, and a `...` ends
	// the document only before a space, a tab or the line's end (testDocumentSeparator).
	after := strings.TrimLeft(rest, " \t")
	return after != "" && after[0] == '#' && (marker == "---" || len(after) < len(rest))
}

// yamlCommentStart returns where a value's comment starts, a `#` at its start or after a space or
// a tab outside a quoted scalar, or -1. A quote starts a scalar at the value's start, and in a
// flow collection after `[`, `{`, `,` or `:` and any spaces. A single-quoted scalar ends at a
// quote that is not doubled and a double-quoted one at a quote with no backslash before it.
func yamlCommentStart(raw string) int {
	flow := raw != "" && (raw[0] == '[' || raw[0] == '{')
	previous := byte(0)
	for index := 0; index < len(raw); index++ {
		character := raw[index]
		switch {
		case character == '#' && (index == 0 || raw[index-1] == ' ' || raw[index-1] == '\t'):
			return index
		case (character == '"' || character == '\'') &&
			(index == 0 || flow && strings.IndexByte("[{,:", previous) >= 0):
			for index++; index < len(raw); index++ {
				if character == '"' && raw[index] == '\\' {
					index++
				} else if character == '\'' && raw[index] == '\'' && index+1 < len(raw) &&
					raw[index+1] == '\'' {
					index++
				} else if raw[index] == character {
					break
				}
			}
		}
		if character != ' ' && character != '\t' {
			previous = character
		}
	}
	return -1
}

// yamlFlowCloses reports whether a flow collection starting a value closes on its line, followed
// by nothing or a comment: each `]` or `}` outside quotes closes the last `[` or `{` open, of its
// own kind, which js-yaml requires. A quote starts a scalar only where one starts, after `[`, `{`,
// `,` or `:` and any spaces, so the quote in `[it's]` is text. A single-quoted scalar ends at a
// quote that is not doubled and a double-quoted one at a quote with no backslash before it, and
// each of its escapes must be one yamlEscapeLength reads. readFlowCollection needs a `,`, a `:`
// or a closer after an entry, so a nested collection must start where an entry does and have
// one of those after it (loader.js at 3.14.1 and 4.1.0).
func yamlFlowCloses(raw string) bool {
	return yamlFlowVerdict(raw, false) == yamlNestingRead
}

// yamlFlowVerdict reads a flow collection as yamlFlowCloses does, and is yamlNestingRefused only
// for what js-yaml refuses whatever follows on the next lines: a closer of the wrong kind or with
// none open, a collection or scalar where readFlowCollection wants a separator, text after the
// collection closes, an anchor or alias with no name, an escape YAML does not define, or a
// mapping key that is a sequence holding a sequence, as in `[[[a]]: 1]` or `{[[a]]: 1}`. A
// collection or quoted scalar still open at the line's end or before a comment, which js-yaml
// reads on over the next lines, or a tag, which js-yaml reads when its schema knows it, is
// yamlNestingUnmodeled. keyed is set for a collection that starts a line, after which a `:`
// makes it a complex key js-yaml reads, also yamlNestingUnmodeled.
func yamlFlowVerdict(raw string, keyed bool) yamlNestingVerdict {
	return yamlFlowScan(raw, keyed, false)
}

// yamlFlowScan is yamlFlowVerdict, and with emptyRefused set it also refuses an empty entry
// before a comma, as in `[,]` or `[1, , 2]`, which js-yaml 4.1.0 refuses ("expected the node
// content") and 3.14.1, which Yarn reads with, reads as null.
func yamlFlowScan(raw string, keyed, emptyRefused bool) yamlNestingVerdict {
	verdict, _ := yamlFlowScanDepth(raw, keyed, emptyRefused)
	return verdict
}

// maxFlowDepth bounds the flow collections yamlFlowScan follows open at once on one line, as
// maxJSONDepth bounds a JSON lockfile's. js-yaml reads each nested collection by a recursive call
// (readFlowCollection through composeNode at 3.14.1 and 4.1.0) with no limit of its own, so a
// deep one ends in a stack overflow at a depth Node.js's stack size sets. pnpm and Yarn write at
// most one level, so a line nested deeper is not modeled, and the scan's state stays a fixed size.
const maxFlowDepth = maxJSONDepth

// yamlFlowScanDepth is yamlFlowScan, and whole is set when it stops, yamlNestingUnmodeled, at a
// form js-yaml reads whatever the next lines hold: a collection that opens more than maxFlowDepth
// deep, a `:` after the outer collection that makes it a complex key, an explicit `?` key or a
// tag. A collection, scalar or comment still open at the line's end leaves it unset.
func yamlFlowScanDepth(raw string, keyed, emptyRefused bool) (verdict yamlNestingVerdict, whole bool) {
	// opens holds the kind of each collection open, depth of them, so the scan allocates
	// nothing. colons counts the value indicators of the entry open in each collection, of which
	// readFlowCollection reads one, and refuses a second ("missed comma"). nested marks a
	// sequence with an entry that is itself a sequence, which js-yaml refuses as a mapping key
	// ("nested arrays are not supported inside keys" in storeMappingPair at 3.14.1 and 4.1.0).
	// empty is set right after a collection opens or a comma, before any entry content.
	var opens [maxFlowDepth]byte
	var colons [maxFlowDepth]uint8
	var nested [maxFlowDepth]bool
	depth := 0
	scalarStart, empty := true, true
	// closed is set after a quoted scalar, an alias or a nested collection ends, across white
	// space, as a key readFlowCollection may follow with a `:` right after it or after spaces.
	closed := false
	for index := 0; index < len(raw); index++ {
		character := raw[index]
		wasClosed, wasEmpty := closed, empty
		if character != ' ' && character != '\t' {
			closed, empty = false, false
		}
		switch {
		case character == '[' || character == '{':
			if !scalarStart {
				return yamlNestingRefused, false
			}
			if depth == maxFlowDepth {
				return yamlNestingUnmodeled, true
			}
			opens[depth], colons[depth], nested[depth], depth = character, 0, false, depth+1
			scalarStart, empty = true, true
		case character == ']' || character == '}':
			open := byte('[')
			if character == '}' {
				open = '{'
			}
			if depth == 0 || opens[depth-1] != open {
				return yamlNestingRefused, false
			}
			after := strings.TrimLeft(raw[index+1:], " \t")
			if depth--; depth == 0 {
				switch {
				case after == "":
					return yamlNestingRead, false
				// readBlockMapping wants white space or the line's end after a flow key's `:`
				// ("a whitespace character is expected after the key-value separator" at 3.14.1
				// and 4.1.0), so `{a: 1}:b` is refused.
				case keyed && after[0] == ':' && (len(after) == 1 || after[1] == ' ' || after[1] == '\t'):
					return yamlNestingUnmodeled, true
				}
				return yamlNestingRefused, false
			}
			if after != "" && strings.IndexByte(",]}:", after[0]) < 0 {
				return yamlNestingRefused, false
			}
			// readFlowCollection stores every entry of a mapping, and an entry of a sequence
			// followed by a `:`, as a key (storeMappingPair), and a sequence with no `:` after it
			// and before its own entry's `:` is an element of the sequence around it.
			parent := depth - 1
			key := after != "" && after[0] == ':' || opens[parent] == '{' && colons[parent] == 0
			switch {
			case key && open == '[' && nested[depth]:
				return yamlNestingRefused, false
			case !key && open == '[' && opens[parent] == '[' && colons[parent] == 0:
				nested[parent] = true
			}
			scalarStart, closed = false, true
		case character == ',':
			if emptyRefused && wasEmpty {
				return yamlNestingRefused, false
			}
			scalarStart, empty = true, true
			if depth > 0 {
				colons[depth-1] = 0
			}
		case character == ':' && (index+1 == len(raw) ||
			strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0 || wasClosed):
			// A `:` is a value indicator before white space, the end or a flow indicator, or
			// after a quoted or collection key, and otherwise part of a plain scalar.
			scalarStart = true
			if depth > 0 {
				if colons[depth-1]++; colons[depth-1] > 1 {
					return yamlNestingRefused, false
				}
			}
		case character == ' ' || character == '\t':
		case scalarStart && character == '?' && (index+1 == len(raw) ||
			strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0):
			// js-yaml reads `? ` as an explicit key (readFlowCollection at 4.1.0), and `?` before
			// a flow indicator as no plain scalar, neither of which pnpm or Yarn writes, so the
			// collection, whose key would otherwise go unchecked, is not modeled.
			return yamlNestingUnmodeled, true
		case scalarStart && character == '!':
			// js-yaml throws for a tag its schema does not know, and pnpm writes none, so a tag
			// is not resolved.
			return yamlNestingUnmodeled, true
		case scalarStart && character == '&':
			// An anchor is a property before the node, which can still be a collection
			// (readFlowCollection reads properties with readNode), and js-yaml ends its name at
			// white space or a flow indicator (readAnchorProperty at 4.1.0).
			start := index
			for index+1 < len(raw) && strings.IndexByte(" \t,[]{}", raw[index+1]) < 0 {
				index++
			}
			// js-yaml refuses an anchor with no name.
			if index == start {
				return yamlNestingRefused, false
			}
		case scalarStart && character == '*' &&
			(index+1 == len(raw) || strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0):
			// js-yaml refuses an alias with no name (readAlias).
			return yamlNestingRefused, false
		case scalarStart && character == '*':
			// An alias is a whole node whose name runs to white space or a flow indicator, and a
			// `:` after it, with no space after the `:`, is the separator, as after a quoted key.
			for index+1 < len(raw) && strings.IndexByte(" \t,[]{}", raw[index+1]) < 0 {
				index++
			}
			scalarStart, closed = false, true
		case character == '#' && (scalarStart || strings.IndexByte(" \t]}", raw[index-1]) >= 0):
			// A comment inside the collection leaves it open on this line.
			return yamlNestingUnmodeled, false
		case scalarStart && (character == '"' || character == '\''):
			ended := false
			for index++; index < len(raw) && !ended; index++ {
				switch {
				case character == '"' && raw[index] == '\\' && index+1 == len(raw):
					return yamlNestingUnmodeled, false
				case character == '"' && raw[index] == '\\':
					length, valid := yamlEscapeLength(raw[index+1:])
					if !valid {
						return yamlNestingMalformed, false
					}
					index += length
				case character == '\'' && raw[index] == '\'' && index+1 < len(raw) &&
					raw[index+1] == '\'':
					index++
				case raw[index] == character:
					ended = true
				}
			}
			if !ended {
				return yamlNestingUnmodeled, false
			}
			// readFlowCollection needs a separator or a closer after an entry, so another
			// scalar right after a quoted one is refused.
			next := strings.TrimLeft(raw[index:], " \t")
			if next == "" {
				return yamlNestingUnmodeled, false
			}
			if strings.IndexByte(",]}:", next[0]) < 0 {
				return yamlNestingRefused, false
			}
			index--
			scalarStart, closed = false, true
		case scalarStart && strings.IndexByte("|>%@`", character) >= 0,
			scalarStart && character == '-' && (index+1 == len(raw) ||
				strings.IndexByte(" \t,[]{}", raw[index+1]) >= 0):
			// No node starts with one of these in a flow collection (readPlainScalar at 3.14.1
			// and 4.1.0), so readFlowCollection reads a null entry and refuses what follows it
			// ("missed comma").
			return yamlNestingRefused, false
		default:
			scalarStart = false
		}
	}
	return yamlNestingUnmodeled, false
}
