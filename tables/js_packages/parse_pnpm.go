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
	// requiresBuild is pnpm's mark, before lockfile version 9.0, of a package with an install
	// script, written only when true.
	requiresBuild bool
	resolution    map[string]string
	// fieldsRead are the pnpmEntryFields read so far, so a repeated one is refused.
	fieldsRead uint8
	// setup marks an entry of the document pnpm 11 writes before the lockfile, and setupType is
	// config or package_manager for one that document's importer declares or that a declared one
	// depends on.
	setup     bool
	setupType string
}

// pnpmEntryFields are the fields of a `packages:` entry the scanner reads, each with its bit in
// fieldsRead.
var pnpmEntryFields = map[string]uint8{"resolution": 1, "dev": 2, "optional": 4,
	"requiresBuild": 8, "name": 16, "version": 32}

// pnpmMappingKeys are the keys read in one YAML mapping. js-yaml and pnpm's Rust reader both
// refuse a file that repeats a key in any mapping (ERR_PNPM_BROKEN_LOCKFILE), so the scanner
// refuses a repeated key in each mapping it reads a value from.
type pnpmMappingKeys map[string]bool

// repeated reports whether key is already in keys, and adds it. A key longer than a package name
// can be is kept as its digest, after a NUL byte no key read from a line has, so a long key costs
// the same as a short one and does not keep its line in memory. Past maxRecordsPerFile keys none is
// added and the declared names are spent, so the result is truncated and the set's size does not
// grow with the file.
func (keys pnpmMappingKeys) repeated(key string, budget *recordBudget) bool {
	if len(key) > maxNameLen {
		key = "\x00" + locationIdentity(key)
	}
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
// layout below: 5 from pnpm 3, 5.1 from pnpm 4 and 5.0, 5.2 from later pnpm 5, 5.3 from pnpm 6,
// 5.4 from pnpm 7, 6.0 from pnpm 8 and from pnpm 7 with use-lockfile-v6, and 9.0 from pnpm 9 and
// later (LOCKFILE_VERSION in packages/constants at each release tag, and LockfileFormat in
// crates/lockfile at v12.28.0). Any other value, such as the 7.0 of pnpm 9's prereleases or the
// 13.0 of pnpm 12's next format, is not read.
var supportedPnpmVersions = map[string]bool{"5": true, "5.1": true, "5.2": true, "5.3": true,
	"5.4": true, "6.0": true, "9.0": true}

// parsePnpm reads the packages of a pnpm-lock.yaml, lockfileVersion 5, 6 and 9.
//
// The file is read by a line scanner over the layout pnpm writes, not a YAML parser: every
// section has a fixed indentation, a package's key is at two spaces, and its fields at four. A
// scanner keeps a few strings at a time rather than a tree of the whole document, and has no
// anchors or nesting to exhaust: an alias such as `*name` is text, which fails every grammar. A file with no lockfileVersion line is not read, and one that
// is hand-written in another YAML style yields fewer packages, which is why the layout is
// stated in the README.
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
		// The keys read in the current YAML document's top level, importers and `packages:`, in
		// the current importer's dependency maps and in the current dependency map, and whether
		// the current dependency has a `version` line.
		topKeys, importerKeys, packageKeys = pnpmMappingKeys{}, pnpmMappingKeys{}, pnpmMappingKeys{}
		depTypeKeys, depNames              = pnpmMappingKeys{}, pnpmMappingKeys{}
		sawDepVersion                      bool
		// The keys read in the current document's `snapshots:`, in the current setup snapshot and
		// in its current dependency map.
		snapshotNames, snapshotFields = pnpmMappingKeys{}, pnpmMappingKeys{}
		snapshotDeps                  = pnpmMappingKeys{}
		// documents counts the `---` lines read, and leadingMarker is whether the first one is the
		// file's first line. sawTopKey is whether a key at column 0 was read.
		documents                int
		leadingMarker, sawTopKey bool
		// setupDeclared is the setup document's lockfileVersion, and sawMainKey whether the
		// document after it has a key at column 0.
		setupDeclared string
		sawMainKey    bool
		// versionUnsupported is set when either document declares a lockfileVersion this table
		// does not read.
		versionUnsupported bool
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
		inSnapshotDeps   bool
	)
	// explicitLine is the line of a `? key` in `packages:` or `snapshots:` until the `:` line after
	// it is read.
	explicitLine := 0
	// Past maxRecordsPerFile records the scan reads on, for the lockfileVersion line and tab
	// indentation, without keeping another entry or declaration.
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
	record := func(name, value, declaredType string) {
		// A name longer than a package name can be is not combined with a value, so a long name
		// repeated over many lines costs no memory.
		if budget.namesSpent || len(name) > maxNameLen {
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
	forEachLine(data, func(number int, line string) bool {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		if strings.TrimLeft(line, " ")[0] == '\t' {
			malformedLine = number
			return false
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		// A file that starts with `---` and has a second one has the document before the lockfile
		// first, and one with only the first is that document alone, as pnpm reads them.
		inSetup := documents == 1 && leadingMarker
		if indent == 0 {
			if explicitLine > 0 {
				malformedLine = explicitLine
				return false
			}
			flush()
			importer, depType, curName = "", "", ""
			section = ""
			if trimmed == "---" {
				// pnpm 11 writes the bootstrap of its own version and configDependencies as a YAML
				// document before the lockfile, the file starting `---` and the lockfile after a
				// second `---` line (yamlDocuments.ts), and js-yaml reads any other file as a single
				// document. Both documents are read, each with its own keys.
				switch {
				case documents == 0 && !sawTopKey:
					documents, leadingMarker = 1, number == 1
				case documents == 1 && leadingMarker:
					// Each document declares its own lockfileVersion, as pnpm writes the setup
					// document's (createEnvLockfile in envLockfile.ts), and the setup document's is
					// checked here, before the lockfile's is read.
					if !sawVersion || !validLockfileVersion(declared) {
						malformedLine = number
						return false
					}
					documents, setupDeclared, declared, sawVersion = 2, declared, "", false
					topKeys, importerKeys, packageKeys = pnpmMappingKeys{}, pnpmMappingKeys{}, pnpmMappingKeys{}
					snapshotNames = pnpmMappingKeys{}
					directs, byKey = make(map[string]pnpmDeclared), make(map[string]pnpmDeclared)
				default:
					malformedLine = number
					return false
				}
				return true
			}
			key, value, isPair := splitKeyValue(trimmed)
			sawTopKey, sawMainKey = true, sawMainKey || documents == 2
			if isPair && topKeys.repeated(key, &budget) {
				malformedLine = number
				return false
			}
			if pnpmDependencyTypes[key+":"] != "" {
				depNames = pnpmMappingKeys{}
			}
			switch {
			case key == "lockfileVersion":
				declared, sawVersion = value, true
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
			case pnpmDependencyTypes[key+":"] != "":
				section, depType = "toplevel", pnpmDependencyTypes[key+":"]
			}
			return true
		}
		// Version 5 and 6 write the project's own dependency maps at the top level, laid out as
		// an importer's are two levels further in.
		mode := section
		if section == "toplevel" {
			mode, importer, indent = "importers", ".", indent+4
		}
		switch mode {
		case "importers":
			switch {
			case indent == 2:
				importer, _, _ = splitKeyValue(trimmed)
				depType, curName, depTypeKeys = "", "", pnpmMappingKeys{}
				if importerKeys.repeated(importer, &budget) {
					malformedLine = number
					return false
				}
			case importer == "":
			case indent == 4:
				// Every key of the importer is checked for a repeat, whatever its value, and a
				// dependency map is told by its key, quoted or not.
				group, _, _ := splitKeyValue(trimmed)
				depType, curName, depNames = pnpmDependencyTypes[group+":"], "", pnpmMappingKeys{}
				if inSetup && importer == "." && depType == "" {
					depType = pnpmSetupDependencyTypes[group+":"]
				}
				if depTypeKeys.repeated(group, &budget) {
					malformedLine = number
					return false
				}
			case depType == "":
			case indent == 6:
				name, value, _ := splitKeyValue(trimmed)
				curName, sawDepVersion = "", false
				// Every name is checked for a repeat, and one longer than a package name can be
				// declares nothing, which record decides.
				if depNames.repeated(name, &budget) {
					malformedLine = number
					return false
				}
				if value == "" {
					curName = name
				} else {
					record(name, value, depType)
				}
			case curName != "":
				if key, value, _ := splitKeyValue(trimmed); key == "version" {
					if sawDepVersion {
						malformedLine = number
						return false
					}
					sawDepVersion = true
					record(curName, value, depType)
				}
			}
		case "packages":
			// The name budget the importers use does not stop the packages.
			if !budget.recordsSpent && !pnpmPackageLine(&currentEntry, &inResolution, &explicitLine,
				flush, func(key string) bool { return packageKeys.repeated(key, &budget) }, number,
				indent, trimmed) {
				malformedLine = number
				if explicitLine > 0 {
					malformedLine = explicitLine
				}
				return false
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
					malformedLine = explicitLine
					return false
				}
				explicitLine = 0
				if field == "" {
					return true
				}
				indent, trimmed = 4, field
			} else if _, stray := cutSeparator(trimmed); indent == 2 && stray {
				malformedLine = number
				return false
			}
			name, value, isPair := splitKeyValue(trimmed)
			if key, explicit := strings.CutPrefix(trimmed, "? "); explicit && indent == 2 {
				name, value, explicitLine = unquote(key), "", number
			}
			// A snapshot key, a setup snapshot's field and a name in its dependency map are each
			// checked for a repeat, a `? key` by its decoded key.
			if indent == 2 && snapshotNames.repeated(name, &budget) {
				malformedLine = number
				return false
			}
			// The lockfile document's snapshot keys are kept for the skipped-package filter of
			// node_modules/.pnpm/lock.yaml, each a dependency path .modules.yaml can name, at most
			// maxRecordsPerFile of them, past which the file is truncated.
			if !inSetup {
				if indent == 2 && snapshotCount >= maxRecordsPerFile {
					budget.namesSpent, snapshotsPartial = true, true
				} else if indent == 2 {
					snapshotCount++
					full := strings.Clone(strings.TrimPrefix(name, "/"))
					snapshotKeys[pnpmSkipKey(full)] = append(snapshotKeys[pnpmSkipKey(full)], full)
				}
				return true
			}
			switch {
			case indent == 2:
				snapshot, inSnapshotDeps, snapshotFields = pnpmWithoutSuffix(name), false, pnpmMappingKeys{}
			case indent == 4:
				if snapshotFields.repeated(name, &budget) {
					malformedLine = number
					return false
				}
				// The key is compared decoded, so `'dependencies':` is a dependency map too.
				inSnapshotDeps = isPair && value == "" &&
					(name == "dependencies" || name == "optionalDependencies")
				snapshotDeps = pnpmMappingKeys{}
			case indent == 6 && inSnapshotDeps && snapshotDeps.repeated(name, &budget):
				malformedLine = number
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
	if explicitLine > 0 && malformedLine == 0 {
		malformedLine = explicitLine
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
	pnpmSetupTypes(entries, setupRoots, setupEdges)
	// A file of the setup document alone has no lockfile document's declarations.
	if documents == 1 && leadingMarker {
		directs, byKey = map[string]pnpmDeclared{}, map[string]pnpmDeclared{}
		setupDeclared = declared
	}
	setupMajor, _ := strconv.Atoi(strings.SplitN(setupDeclared, ".", 2)[0])
	result := pnpmResult(declared, major, entries, pnpmDeclarations{directs: directs, byKey: byKey},
		pnpmDeclarations{directs: setupDirects, byKey: setupByKey, declared: setupDeclared,
			major: setupMajor}, snapshotKeys)
	result.PnpmSnapshotsPartial = snapshotsPartial
	budget.mark(&result)
	return result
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
// and its fields are at four. It reports false for an inline resolution mapping that does not
// close on its line, for a line at two spaces that js-yaml does not write there: one that is not a
// `key:`, a `key: value`, a `? key`, or a `:` line after an explicit key, and for a key that
// repeated reports was read before, or a field or resolution field the entry already has.
// explicitLine is the line of a `? key` whose `:` line has not been read, set here and cleared by
// that line, and any other line after the key, or a `:` line after none, is refused.
func pnpmPackageLine(current **pnpmEntry, inResolution *bool, explicitLine *int, flush func(),
	repeated func(key string) bool, number, indent int, trimmed string) bool {
	switch {
	case *explicitLine > 0:
		// js-yaml writes a key longer than 1,024 characters as `? key`, and on the next line `:`
		// alone or `: ` followed by the first field of its value, which writeBlockMapping writes
		// compact there (dumper.js in nodeca/js-yaml 4.1.0), with the other fields at four spaces.
		field, separated := cutSeparator(trimmed)
		if indent != 2 || !separated {
			return false
		}
		*explicitLine = 0
		if field != "" {
			return pnpmPackageLine(current, inResolution, explicitLine, flush, repeated, number, 4,
				field)
		}
	case indent == 2:
		if _, stray := cutSeparator(trimmed); stray {
			return false
		}
		key := strings.TrimPrefix(trimmed, "? ")
		if key == trimmed && !strings.HasSuffix(trimmed, ":") {
			// A key with its value on the line, such as `foo@1.0.0: {}`, ends the entry before it
			// and starts none, because it has no fields. A line with no colon names no key, and
			// the fields after it would otherwise be read into the entry before it.
			if pairKey, _, isPair := splitKeyValue(trimmed); !isPair || repeated(pairKey) {
				return false
			}
			flush()
			return true
		}
		flush()
		entryKey := unquote(strings.TrimSuffix(key, ":"))
		if repeated(entryKey) {
			return false
		}
		*current = &pnpmEntry{key: entryKey}
		if key != trimmed {
			*explicitLine = number
		}
	case *current == nil:
	case indent == 4:
		*inResolution = false
		key, value, isPair := splitKeyValue(trimmed)
		// js-yaml refuses a line among an entry's fields that is not a key, a colon and a space or
		// the line's end, so `resolution` alone is not the start of a resolution mapping.
		if !isPair {
			return false
		}
		if bit := pnpmEntryFields[key]; bit != 0 {
			if (*current).fieldsRead&bit != 0 {
				return false
			}
			(*current).fieldsRead |= bit
		}
		switch key {
		case "resolution":
			// A quoted scalar is a string, which js-yaml does not read as a mapping, however its
			// text reads once decoded.
			_, raw, _ := splitKeyRaw(trimmed)
			// js-yaml reads a value after any number of spaces, as unquote does.
			if raw = strings.TrimLeft(raw, " "); strings.HasPrefix(raw, `"`) ||
				strings.HasPrefix(raw, "'") {
				return false
			}
			(*current).resolution = map[string]string{}
			if value == "" {
				*inResolution = true
			} else if !flowMap(value, (*current).resolution) {
				return false
			}
		case "dev":
			(*current).dev = value == "true"
		case "optional":
			(*current).optional = value == "true"
		case "requiresBuild":
			(*current).requiresBuild = value == "true"
		case "name":
			(*current).name = value
		case "version":
			(*current).version = value
		}
	case indent == 6 && *inResolution:
		key, value, isPair := splitKeyValue(trimmed)
		if !isPair {
			return false
		}
		if pnpmResolutionKeys[key] {
			if _, read := (*current).resolution[key]; read {
				return false
			}
			(*current).resolution[key] = value
		}
	}
	return true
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
	project, setup pnpmDeclarations, snapshotKeys map[string][]string) parseResult {
	gathered := newCollector(declared)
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
			found.pnpmKeys = []string{strings.Clone(key)}
		case len(snapshots) > 0:
			found.pnpmSnapshotBases = []string{strings.Clone(pnpmSkipKey(key))}
		default:
			found.pnpmBases = []string{strings.Clone(key)}
		}
		if qualified && !local {
			found.identity = "registry:" + registryName
		}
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
		found.integrity = entry.resolution["integrity"]
		switch {
		case entry.resolution["type"] == "git" || entry.resolution["repo"] != "":
			found.resolved, found.kind = entry.resolution["repo"], kindGit
		case entry.resolution["directory"] != "":
			found.resolved, found.kind = "file:"+entry.resolution["directory"], kindLocal
		default:
			found.resolved = entry.resolution["tarball"]
			// pnpm 11.0.0 to 11.0.2 wrote a `file:` tarball's resolution with no `tarball`, and
			// pnpm's pkgSnapshotToResolution rebuilds it from the key's version part (pnpm PR
			// #11410), so that path is the location, as the `tarball` field would be.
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

// pnpmVersionValue reports whether an importer's value is a version, with or without a peer suffix,
// such as `1.0.0`, `1.0.0(react@18.2.0)` or, in a 5.x lockfile, `1.0.0_react@18.2.0`, rather than
// a value that names a package, such as an alias's `1password-cli@1.0.0`, `1.2.3-tools@2.0.0` or,
// in a 6.0 or later lockfile, `1.2.3_tools@2.0.0`, whose name can also start with a digit or with a
// version. The whole value without its peer suffix is a semantic version.
func pnpmVersionValue(value string, legacy bool) bool {
	return versionRe.MatchString(pnpmStripPeers(value, legacy))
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
// spaces and tabs before it.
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
		if line[index] != ':' {
			continue
		}
		if raw, ok = cutSeparator(line[index:]); ok {
			return line[:index], raw, true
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

// quoteEnd returns the index of the quote that closes the quoted scalar line starts with, or -1.
// In single quotes YAML writes a quote as two, and in double quotes a backslash escapes the next
// character.
func quoteEnd(line string) int {
	for index := 1; index < len(line); index++ {
		switch {
		case line[0] == '"' && line[index] == '\\':
			index++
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
// containing ", ", is one value. It reports false for a value that is not one mapping that opens
// with `{` and closes with `}`, such as `[` or a plain scalar, which pnpm never writes there and
// js-yaml does not read as a mapping, for a field it keeps that is repeated, and for a quoted
// scalar that does not close before the `}`, which js-yaml refuses.
func flowMap(text string, into map[string]string) bool {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "{") || !strings.HasSuffix(text, "}") {
		return false
	}
	text = strings.TrimSuffix(strings.TrimPrefix(text, "{"), "}")
	for text != "" {
		pair, rest, open := scanFlowItem(text)
		if open {
			return false
		}
		if key, value, ok := splitKeyValue(strings.TrimSpace(pair)); ok && pnpmResolutionKeys[key] {
			if _, read := into[key]; read {
				return false
			}
			into[key] = value
		}
		text = rest
	}
	return true
}

// cutFlowItem returns the text before the first ", " that is outside a quoted scalar, and the text
// after it. A quote opens a scalar only where a key or a value starts, at the start of the text or
// after ": ", so a plain value such as `file:it's.tgz` is not read as quoted. Inside single quotes
// YAML writes a quote as two, and inside double quotes a backslash escapes the next character.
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
			index++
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
