package js_packages

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// parseBun reads the packages of a bun.lock, lockfileVersion 0 to 3. Bun writes `packages` and
// `workspaces` the same way in each: version 2 adds checks Bun makes when it reads the file, and
// version 3, which Bun writes when `overrides` has scoped rules, allows an object as an
// `overrides` value. `overrides` is not read here, nor `configVersion`, which Bun 1.4 adds.
//
// A registry package's entry is `[identifier, registry, metadata, integrity]`: the identifier is
// `name@version`, or `name@npm:real@version` for an alias, the registry is the registry's URL
// when it is not the default and an empty string otherwise, and the integrity is the fourth
// element, an empty string when Bun has none. A package fetched from git, a tarball or a path
// has an entry whose identifier names where it comes from, with no semantic version, so it is
// skipped and not counted. A registry identifier whose version is not a semantic version is
// counted. A workspace member, `name@workspace:path`, is the project's own code,
// and `name@root:` is the project itself, so neither is listed. A package the workspace under
// the empty key declares is direct_root, and one only another workspace declares is
// direct_workspace. The root's declarations match the
// top-level key of the package's name. A workspace whose copy of a dependency differs from the
// top-level one has it under `<workspace package name>/<dependency>`, or under `./<workspace
// package name>/<dependency>` when the top-level key of the workspace's name is not the workspace,
// so a member's declaration matches that nested key when it exists, and the top-level key
// otherwise. The metadata object,
// the third element, has `"hasInstallScript": true` for a package with an install
// script. Bun 1.1.39 through 1.4.3 never write the key, and 1.4.4 and later write it only when
// true, under the same lockfileVersion values, so a package without it is not known to lack an
// install script.
//
// The file is checked as JSON first, and then each `packages` entry and each declared name is read
// on its own, at most maxRecordsPerFile of each, so the memory a parse takes does not grow with
// the number of records in the file.
func parseBun(data []byte) parseResult {
	stripped, terminated := devclients.StripJSONC(devclients.StripBOM(data))
	if !terminated {
		return parseResult{Malformed: true}
	}
	if result, malformed := malformedJSON(stripped); malformed {
		return result
	}
	var versionRaw, workspacesRaw, packagesRaw []byte
	isObject := jsonMembers(stripped, func(key string, value []byte) bool {
		switch key {
		case "lockfileVersion":
			versionRaw = value
		case "workspaces":
			workspacesRaw = value
		case "packages":
			packagesRaw = value
		}
		return true
	})
	var lockfileVersion int
	if !isObject || jsonNull(versionRaw) || json.Unmarshal(versionRaw, &lockfileVersion) != nil {
		return parseResult{Malformed: true}
	}
	if lockfileVersion < 0 || lockfileVersion > 3 {
		return parseResult{Unsupported: true}
	}
	// Bun's reader checks the version first, and then refuses a file whose `workspaces` is not an
	// object or has no workspace under the empty key, the project root (`Missing a workspaces
	// object property` and `Expected root package` in bun.lock.rs at bun-v1.4.5).
	if workspacesRaw == nil || workspacesRaw[0] != '{' || jsonMember(workspacesRaw, "") == nil ||
		!jsonObjectOrNull(packagesRaw) {
		return parseResult{Malformed: true}
	}
	var budget recordBudget
	// packages are the first maxRecordsPerFile entries, as raw slices of the file.
	packages := make(map[string][]byte)
	if !jsonNull(packagesRaw) {
		jsonMembers(packagesRaw, func(key string, value []byte) bool {
			if !budget.record() {
				return false
			}
			packages[key] = value
			return true
		})
	}
	// declared and rootDeclared are by `packages` key.
	declared := make(map[string]string)
	rootDeclared := make(map[string]bool)
	workspaces, ok := 0, true
	// identifiers are the identifiers bunLinkedWorkspace decoded, by `packages` key, so a name that
	// many workspaces have is decoded once.
	identifiers := make(map[string]string)
	if !jsonNull(workspacesRaw) {
		jsonMembers(workspacesRaw, func(workspaceKey string, workspace []byte) bool {
			workspaces++
			ok = bunDeclarations(workspaceKey, workspace, packages, identifiers, declared, rootDeclared,
				&budget)
			return ok
		})
	}
	if !ok {
		return parseResult{Malformed: true}
	}
	gathered := newCollector(strconv.Itoa(lockfileVersion))
	for _, key := range sortedKeys(packages) {
		found, ok := bunCandidate(packages[key])
		if !ok {
			gathered.drop()
			continue
		}
		if found.skip {
			continue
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
	budget.mark(&gathered.result)
	return gathered.finish()
}

// bunDeclarations records, by `packages` key, the dependencies one workspace declares, each
// dependency read counted as a declared name, apart from an optional dependency the workspace lists
// as unresolved. It reports false when the workspace is not an object or its name, a dependency
// map, a dependency's range, its unresolved list or its optionalPeers list has another type.
func bunDeclarations(workspaceKey string, workspace []byte, packages map[string][]byte,
	identifiers, declared map[string]string, rootDeclared map[string]bool, budget *recordBudget) bool {
	var info struct {
		Name string `json:"name"`
	}
	// A null decodes without an error, so the type is checked first.
	if workspace[0] != '{' || json.Unmarshal(workspace, &info) != nil {
		return false
	}
	ok := true
	// Bun 1.4.4 and later key the copies of a workspace whose name a root dependency took, so that
	// the top-level key of that name is not the workspace's own entry, under `./<workspace
	// name>/`, and its reader looks a declaration up there and then at the top level (Tree.rs and
	// bun.lock.rs at bun-v1.4.5). Any other workspace's copies are under `<workspace name>/`.
	prefix := info.Name + "/"
	if workspaceKey != "" && !bunLinkedWorkspace(packages, identifiers, info.Name, workspaceKey) {
		prefix = "./" + prefix
	}
	// Bun 1.4.4 and later list under `unresolved` the optional dependencies an install did not
	// resolve although the tree has another package of that name, so that its reader does not
	// resolve them to that package, and its reader refuses a value that is not an array of strings
	// (bun.lock.rs at bun-v1.4.5). Such a declaration makes no package direct.
	unresolved := map[string]bool{}
	if names := jsonMember(workspace, "unresolved"); names != nil {
		isArray := jsonElements(names, func(element []byte) bool {
			var name string
			if element[0] != '"' || json.Unmarshal(element, &name) != nil {
				ok = false
				return false
			}
			if !budget.name() {
				return false
			}
			unresolved[name] = true
			return true
		})
		if !isArray || !ok {
			return false
		}
	}
	// The reader refuses an optionalPeers value that is not an array of strings the same way, null
	// included, and the names are not needed, so each element is only checked.
	if names := jsonMember(workspace, "optionalPeers"); names != nil {
		isArray := jsonElements(names, func(element []byte) bool {
			ok = element[0] == '"'
			return ok
		})
		if !isArray || !ok {
			return false
		}
	}
	jsonMembers(workspace, func(group string, names []byte) bool {
		depType, declares := npmDeclarationGroups[group]
		// Bun's reader refuses a dependency group that is not an object, null included
		// (parse_append_dependencies in bun.lock.rs at bun-v1.4.5).
		switch {
		case !declares:
			return true
		case names[0] != '{':
			ok = false
			return false
		}
		jsonMembers(names, func(name string, value []byte) bool {
			// Bun's reader refuses a range that is not a string (parse_append_dependencies in
			// bun.lock.rs at bun-v1.4.5).
			if value[0] != '"' {
				ok = false
				return false
			}
			// Every dependency read is a declared name, and a name longer than a package name
			// can be is not combined with the workspace's, so a long name repeated over many
			// dependencies costs no memory.
			if !budget.name() {
				return false
			}
			if len(name) > maxNameLen || len(info.Name) > maxNameLen ||
				(depType == dependencyTypeOptional && unresolved[name]) {
				return true
			}
			key := name
			if nested := prefix + name; workspaceKey != "" && info.Name != "" &&
				packages[nested] != nil {
				key = nested
			} else if !nameRe.MatchString(name) {
				// A key that is itself a package name is at the top of the tree.
				return true
			}
			declared[key] = declaredDependencyType(declared[key], depType)
			rootDeclared[key] = rootDeclared[key] || workspaceKey == ""
			return true
		})
		// The package record cap does not stop the declarations, only the name budget does.
		return ok && !budget.namesSpent
	})
	return ok
}

// bunLinkedWorkspace reports whether the top-level `packages` entry name is the workspace at path,
// `["<name>@workspace:<path>"]`, rather than a root dependency's package of the same name or
// none. Each entry's identifier is decoded once and kept in identifiers, so the work is bounded by
// the file's size however many workspaces have one name.
func bunLinkedWorkspace(packages map[string][]byte, identifiers map[string]string,
	name, path string) bool {
	raw := packages[name]
	if raw == nil {
		return false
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
	return ok && entryName == name && spec == "workspace:"+path
}

// bunEntry is a candidate and whether the entry is skipped: a workspace member, the project's own
// `root:` entry, or a package with no semantic version.
type bunEntry struct {
	candidate
	skip bool
}

// maxBunElements is the most elements Bun's writer gives a `packages` array: an npm package has
// its identifier, registry, metadata object and integrity, and a git package its identifier,
// metadata object, commit and integrity. Every other kind has fewer.
const maxBunElements = 4

// bunCandidate reads one `packages` array. It reports false for a value that is not an array
// with an identifier string in its first place, an array with more elements than Bun writes, or
// a registry entry with fewer than four elements or with an element of a type Bun's writer does
// not give it there: Bun writes `[identifier, registry, metadata, integrity]` with a string
// registry, empty for the default one, a metadata object and a string integrity, and its reader
// refuses a missing element or any other type (bun.lock.rs at bun-v1.4.5).
func bunCandidate(raw []byte) (bunEntry, bool) {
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
	name, spec, ok := splitDescriptor(identifier)
	if !ok {
		return bunEntry{}, false
	}
	name = realName(name, spec)
	if after, found := strings.CutPrefix(spec, "npm:"); found {
		_, spec, _ = splitDescriptor(after)
	}
	entry := bunEntry{candidate: candidate{name: name, version: spec}}
	if !versionRe.MatchString(spec) && bunVersionless(spec) {
		// Bun's reader refuses such an entry without an object in the second place, apart from a
		// workspace member's (bun.lock.rs at bun-v1.4.5), so one is counted.
		if !strings.HasPrefix(spec, "workspace:") && (count < 2 || registryRaw[0] != '{') {
			return bunEntry{}, false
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
	if metadata[0] != '{' {
		return bunEntry{}, false
	}
	if registryRaw[0] != '"' || json.Unmarshal(registryRaw, &entry.resolved) != nil {
		return bunEntry{}, false
	}
	if integrityRaw[0] != '"' || json.Unmarshal(integrityRaw, &entry.integrity) != nil {
		return bunEntry{}, false
	}
	entry.installScript = bunInstallScript(metadata)
	return entry, true
}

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

// bunInstallScript reads the install-script mark from a package's metadata object: yes when it
// has `"hasInstallScript": true`, and empty otherwise. Bun 1.1.39 through 1.4.3 write no such
// key, under the same lockfileVersion values as the versions that do, so an absent key, `false`
// or a value that does not decode says nothing either way.
func bunInstallScript(metadata []byte) string {
	var info struct {
		HasInstallScript bool `json:"hasInstallScript"`
	}
	if json.Unmarshal(metadata, &info) == nil && info.HasInstallScript {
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
