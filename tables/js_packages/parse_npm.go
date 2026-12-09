package js_packages

import (
	"encoding/json"
	"iter"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// npmPackage is the part of one `packages` entry this table reads. The empty key is the project
// itself, and a key outside any node_modules directory is a workspace member or the target of a
// link. Those entries declare dependencies, which are read into declared, and the project entry
// records its workspace patterns. The other entries do not need either.
type npmPackage struct {
	Name             string      `json:"name"`
	Version          string      `json:"version"`
	Resolved         npmLocation `json:"resolved"`
	Integrity        string      `json:"integrity"`
	Dev              bool        `json:"dev"`
	Optional         bool        `json:"optional"`
	DevOptional      bool        `json:"devOptional"`
	Peer             bool        `json:"peer"`
	Link             bool        `json:"link"`
	HasInstallScript bool        `json:"hasInstallScript"`
	declared         map[string]string
	// linksRoot marks a link whose resolved is the empty path, the project itself, which arborist
	// writes for a dependency on the root package (metaFromNode in shrinkwrap.js).
	linksRoot bool
	// dropped marks an entry under node_modules that did not decode. It is counted and not
	// listed, and a declaration of its name still resolves to its directory.
	dropped bool
}

// npmLocation is a `resolved` value: a string, or false, which npm 6 writes for some packages
// (npm/cli issue 1138) and which records no location.
type npmLocation string

// UnmarshalJSON reads false as no location and anything else as a string.
func (location *npmLocation) UnmarshalJSON(data []byte) error {
	if string(data) == "false" {
		*location = ""
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	*location = npmLocation(text)
	return nil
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
}

const nodeModules = "node_modules/"

// underNodeModules reports whether a path relative to the project has a node_modules directory as
// one of its components, so a workspace directory such as my-node_modules/x is not taken for one.
func underNodeModules(key string) bool { return lastNodeModules(key) >= 0 }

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
// to 3. A file with no lockfileVersion, as npm 2 to 4 wrote for a shrinkwrap, has the version 1
// layout. The version picks the one map that is read: `packages` for version 2 and 3, even when
// it is empty, and `dependencies` for version 1 or for a version 2 or 3 file whose `packages` is
// absent or null. The top level must be a JSON object.
func parseNPM(data []byte) parseResult { return parseNPMLock(data, false) }

// parseNPMHidden reads the packages of node_modules/.package-lock.json, the hidden lockfile npm 7
// and later write after an install. It has the `packages` layout, keyed by install path, and no
// entry for the project root and no `dependencies`, so no relationship is reported. npm 7.0 to
// 8.0 write it at version 2, the one version their arborist (1.0.0 to 3.0.0) writes for any file,
// and npm 8.1 and later at version 3 (`hiddenLockfile ? 3` in arborist 4.0.1's shrinkwrap.js), so
// another version is not read.
func parseNPMHidden(data []byte) parseResult { return parseNPMLock(data, true) }

// parseNPMLock reads either. With hidden set, it admits only lockfile versions 2 and 3.
//
// The file is checked as JSON first, and then each record is decoded on its own, so the memory a
// parse takes is bounded by maxRecordsPerFile rather than by the number of records in the file.
func parseNPMLock(data []byte, hidden bool) parseResult {
	// npm reads the file through json-parse-even-better-errors, which removes a byte order mark.
	data = devclients.StripBOM(data)
	if result, malformed := malformedJSON(data); malformed {
		return result
	}
	var versionRaw, packagesRaw, dependenciesRaw []byte
	isObject := jsonMembers(data, func(key string, value []byte) bool {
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
	lockfileVersion := 0
	// npm writes the hidden lockfile only at version 2 or 3, so one without a version is not one.
	if !isObject || (!jsonNull(versionRaw) && json.Unmarshal(versionRaw, &lockfileVersion) != nil) ||
		(hidden && jsonNull(versionRaw)) {
		return parseResult{Malformed: true}
	}
	if lockfileVersion < 0 || lockfileVersion > 3 || (hidden && lockfileVersion < 2) {
		return parseResult{Unsupported: true}
	}
	// Only the map that is read is checked, so a version 2 or 3 file with `packages` is not
	// refused for a `dependencies` value npm does not read.
	// arborist's Shrinkwrap.load reads `dependencies` as version 1's tree when `packages` is absent
	// or null, at any version, and `"packages": {}` lists nothing. npm writes the hidden lockfile
	// with `packages` and without `dependencies`, and it is read for `packages` only.
	legacy := lockfileVersion < 2 || (!hidden && jsonNull(packagesRaw))
	if legacy && !jsonObjectOrNull(dependenciesRaw) {
		return parseResult{Malformed: true}
	}
	declared := ""
	if lockfileVersion > 0 {
		declared = strconv.Itoa(lockfileVersion)
	}
	gathered := newCollector(declared)
	var budget recordBudget
	if !legacy {
		packages, workspaces, ok := npmReadPackages(packagesRaw, &budget)
		if !ok {
			return parseResult{Malformed: true}
		}
		gathered.result.WorkspaceLimit = npmPackages(gathered, packages, workspaces, &budget)
	} else {
		npmDependenciesV1(gathered, dependenciesRaw, &budget)
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// jsonObjectOrNull reports whether a raw JSON value is an object, null or absent.
func jsonObjectOrNull(value []byte) bool {
	return jsonNull(value) || value[0] == '{'
}

// npmReadPackages decodes the entries of a version 2 or 3 `packages` object one at a time, at most
// maxRecordsPerFile of them, and reads the declarations of each entry outside node_modules and the
// workspace patterns of the project entry, at most maxRecordsPerFile names. An entry under
// node_modules that is not an object or has a field of a type npm does not write is marked dropped,
// because each entry decodes on its own. It reports false for such an entry outside node_modules,
// the project, a workspace member or a link target, whose declarations decide every relationship,
// and for a `packages` value that is not an object.
func npmReadPackages(raw []byte, budget *recordBudget) (map[string]npmPackage, npmWorkspaces, bool) {
	packages := make(map[string]npmPackage)
	var workspaces npmWorkspaces
	if jsonNull(raw) {
		return packages, workspaces, true
	}
	ok := true
	isObject := jsonMembers(raw, func(key string, value []byte) bool {
		if !budget.record() {
			return false
		}
		var entry npmPackage
		// null decodes into a struct without an error, so the type is checked first.
		if value[0] != '{' || json.Unmarshal(value, &entry) != nil {
			if !underNodeModules(key) {
				ok = false
				return false
			}
			packages[key] = npmPackage{dropped: true}
			return true
		}
		// An absent resolved and an empty one both decode as empty, so the member is looked up
		// only for a link with neither.
		if entry.Link && entry.Resolved == "" {
			entry.linksRoot = string(jsonMember(value, "resolved")) == `""`
		}
		if !underNodeModules(key) {
			entry.declared, ok = npmDeclarations(value, budget)
			if ok && key == "" {
				workspaces = npmWorkspacePatterns(jsonMember(value, "workspaces"), budget)
			}
		}
		packages[key] = entry
		return ok
	})
	return packages, workspaces, ok && isObject
}

// npmDeclarations maps the names an entry's dependency maps declare to their dependency type, as
// declaredDependencyType picks it for a name in several maps. It reports false when a map is not
// an object. npm's JSON reader keeps the last value of a repeated key, so of a dependency map the
// entry repeats only the last is read, in the order of the last occurrences.
func npmDeclarations(entry []byte, budget *recordBudget) (map[string]string, bool) {
	type group struct {
		key string
		raw []byte
	}
	var groups []group
	jsonMembers(entry, func(key string, raw []byte) bool {
		if _, declares := npmDeclarationGroups[key]; declares {
			// slices.DeleteFunc removes an earlier occurrence of the key, at most one.
			groups = append(slices.DeleteFunc(groups, func(each group) bool { return each.key == key }),
				group{key, raw})
		}
		return true
	})
	names := make(map[string]string)
	for _, each := range groups {
		switch {
		case jsonNull(each.raw):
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
// it, its fsParent chain, nearest first, then the one at the top. Each directory above a member
// that is looked up, and each lookup of a name in one, is charged to budget as a declared name.
// A member's names are looked up in sorted order, so every query charges the same lookups, and a
// name whose lookup the budget refuses before a directory has it is not declared, because the top
// copy is the answer only when every nearer directory was checked.
func npmPackages(gathered *collector, packages map[string]npmPackage,
	workspaces npmWorkspaces, budget *recordBudget) int64 {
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
	// A file without the project entry records no workspace patterns. npm keeps workspaces inside
	// the project, so only a target outside it is known not to be one. Each target is matched
	// once, by its cleaned path, so a match bound reached between the two passes below does not
	// decide one target two ways.
	members := make(map[string]bool)
	member := func(target string) bool {
		if !hasRoot {
			return !outsideProject(target)
		}
		cleaned := path.Clean(strings.TrimPrefix(target, "./"))
		matched, decided := members[cleaned]
		if !decided {
			matched = workspaces.match(cleaned)
			members[cleaned] = matched
		}
		return matched
	}
	for _, key := range keys {
		entry := packages[key]
		if underNodeModules(key) || entry.Link || (key != "" && !member(key)) {
			continue
		}
		// A declared name resolves to the nearest node_modules directory that has the package,
		// the member's own, then each recorded directory's above it, then the one at the top.
		relationship := relationshipDirectWorkspace
		if key == "" {
			relationship = relationshipDirectRoot
		}
		// A key longer than a resolved location is not combined with a name, so where the
		// member's names resolve is not established. They are not declared, rather than taken
		// for the copy at the top, and the file is truncated.
		if len(key) > maxResolvedLen {
			budget.namesSpent = true
			continue
		}
		var enclosing []string
		refused := false
		for parent := key; ; {
			slash := strings.LastIndexByte(parent, '/')
			if slash < 0 {
				break
			}
			if !budget.name() {
				refused = true
				break
			}
			parent = parent[:slash]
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
			// string repeated over many declarations costs no memory.
			if len(name) > maxNameLen {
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
				if nested := strings.TrimPrefix(directory+"/"+target, "/"); nested != target {
					if _, held := packages[nested]; held {
						target, found = nested, true
						break
					}
				}
			}
			if nameRefused && !found {
				continue
			}
			declare(target, relationship, declaredType)
			// npm's linked install strategy writes the declared name as a link into
			// node_modules/.store, and the link's target is the entry that is listed.
			if linked := packages[target]; linked.Link && npmStoreTargetRe.MatchString(string(linked.Resolved)) {
				declare(string(linked.Resolved), relationship, declaredType)
			}
		}
	}
	// A link's target outside the linked strategy's store, such as a `file:` dependency on a
	// directory under another directory's node_modules, is listed through the link to it.
	linkTargets := make(map[string]bool)
	for _, entry := range packages {
		if target := string(entry.Resolved); entry.Link && !npmStoreTargetRe.MatchString(target) {
			linkTargets[target] = true
		}
	}
	for _, key := range keys {
		entry := packages[key]
		position := lastNodeModules(key)
		// The project itself, a workspace member and a link target are not listed by their own
		// key. A target is listed through the link to it.
		if position < 0 || linkTargets[key] {
			continue
		}
		// npm's linked install strategy writes an empty entry for each node_modules/.store/<key>
		// directory, whose key ends at the store's directory with no node_modules after it, and
		// whose packages are under its own node_modules. It is not a package.
		if strings.HasPrefix(key[position+len(nodeModules):], ".store/") {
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
			integrity: entry.Integrity, dependencyType: dependencyType, installScript: installScriptNo}
		if entry.Link {
			// A target in the store npm's linked install strategy writes is listed by its own key.
			// A link to the project itself, as to a workspace member, is the project's own code.
			target := string(entry.Resolved)
			if npmStoreTargetRe.MatchString(target) || (target != "" && member(target)) || entry.linksRoot {
				continue
			}
			linked, recorded := packages[target]
			if target == "" || !recorded {
				gathered.drop()
				continue
			}
			entry.Name, entry.Version = linked.Name, linked.Version
			entry.HasInstallScript = linked.HasInstallScript
			// The target is checked as a `file:` location, so a credential format in it is
			// counted, and only the local kind is reported.
			found.version, found.resolved, found.integrity = linked.Version, "file:"+target,
				linked.Integrity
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

// outsideProject reports whether a path npm records relative to the project, such as a link's
// target, is outside the project directory.
func outsideProject(target string) bool {
	cleaned := path.Clean(target)
	return cleaned == ".." || strings.HasPrefix(cleaned, "../") || path.IsAbs(cleaned) ||
		(len(cleaned) > 1 && cleaned[1] == ':')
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
	work  int64
	limit int64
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
// group's own commas are those outside any group nested in it.
func braceGroup(pattern string) (start, end int, values []string, bound int64) {
	// Each open group is its index times two, plus one once it has a comma of its own.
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
			stack[depth] = index * 2
			depth++
		case pattern[index] == ',' && depth > 0:
			stack[depth-1] |= 1
		case pattern[index] == '}' && depth > 0:
			depth--
			open, body := stack[depth]/2, pattern[stack[depth]/2+1:index]
			sequence := stack[depth]%2 == 0 && len(body) <= maxSequenceBody &&
				(numericSequenceRe.MatchString(body) || alphaSequenceRe.MatchString(body))
			if (stack[depth]%2 == 1 || sequence) && (start < 0 || open < start) {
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

// packageNameAt returns the package name at the start of the path below a node_modules
// directory: a scope and a name, or a name.
func packageNameAt(tail string) string {
	segments := strings.SplitN(tail, "/", 3)
	if strings.HasPrefix(tail, "@") && len(segments) >= 2 {
		return segments[0] + "/" + segments[1]
	}
	return segments[0]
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
		if jsonNull(current.dependencies) {
			continue
		}
		// npm's JSON reader keeps the last value of a repeated key, so of a name a level repeats
		// only the last entry is read. The first maxRecordsPerFile members are indexed, and a
		// member after them, whose name can repeat one already read, stops the read and truncates
		// the file, as the record cap does.
		last, position := make(map[string]int), 0
		jsonMembers(current.dependencies, func(name string, _ []byte) bool {
			last[name], position = position, position+1
			return position < maxRecordsPerFile
		})
		position = 0
		jsonMembers(current.dependencies, func(name string, raw []byte) bool {
			position++
			if position > maxRecordsPerFile {
				budget.recordsSpent = true
				return false
			}
			if index, indexed := last[name]; indexed && index != position-1 {
				return true
			}
			if !budget.record() {
				return false
			}
			entry, children, ok := npmEntryV1(raw)
			if !ok {
				gathered.drop()
				return true
			}
			// A registry entry with no version is counted, and its children are still read.
			missing := entry.Version == "" && !nonRegistry(string(entry.Resolved))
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
					integrity: entry.Integrity, dependencyType: dependencyType})
			}
			if jsonNull(children) {
				return true
			}
			if current.depth+1 > maxNestingDepth {
				jsonMembers(children, func(string, []byte) bool {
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

// npmEntryV1 decodes one version 1 entry and returns its raw children. It reports false for an
// entry that is not an object or has a field of a type npm does not write.
func npmEntryV1(raw []byte) (entry npmDependencyV1, children []byte, ok bool) {
	ok = true
	isObject := jsonMembers(raw, func(key string, value []byte) bool {
		var target any
		switch key {
		case "version":
			target = &entry.Version
		case "resolved":
			target = &entry.Resolved
		case "integrity":
			target = &entry.Integrity
		case "dev":
			target = &entry.Dev
		case "optional":
			target = &entry.Optional
		case "devOptional":
			target = &entry.DevOptional
		case "peer":
			target = &entry.Peer
		case "dependencies":
			children, ok = value, jsonObjectOrNull(value)
			return ok
		default:
			return true
		}
		ok = json.Unmarshal(value, target) == nil
		return ok
	})
	return entry, children, ok && isObject
}
