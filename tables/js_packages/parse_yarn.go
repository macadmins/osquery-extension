package js_packages

import (
	"bytes"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// yarnEntry is one entry of a yarn.lock as the line scanner read it. name and spec are the first
// descriptor of the entry's header, and descriptors the descriptors in it that are kept.
// dependencies are the `name: range` lines of its `dependencies`, as yarnDescriptor writes them.
type yarnEntry struct {
	name, spec string
	// packageName is Classic's `name` field, which implodeEntry in yarnpkg/yarn's lockfile writes
	// when the package's name is not the one its descriptor names.
	packageName  string
	descriptors  []yarnDeclaration
	version      string
	resolved     string
	integrity    string
	resolution   string
	checksum     bool
	dependencies []string
	// moreDependencies is set when the entry lists more dependencies than are kept.
	moreDependencies bool
	// keys are what Yarn keys the entry by: Berry's whole header, decoded, and each of Classic's
	// descriptors. keysPartial is set when the name budget kept only some of Classic's.
	keys        []string
	keysPartial bool
}

// yarnDeclaration is a descriptor as yarnDescriptor writes it, and the workspace it is bound to:
// the locator of Yarn Berry's `::locator=` parameter, decoded, such as `app@workspace:.`, or "" for
// a descriptor with none. A declaration a workspace makes is bound to that workspace's resolution.
type yarnDeclaration struct {
	descriptor, workspace string
}

const (
	yarnClassicMarker = "# yarn lockfile v1"
	yarnBerryMarker   = "__metadata:"
)

// yarnBerryVersions are the `__metadata` versions Yarn Berry writes, LOCKFILE_VERSION in
// packages/yarnpkg-core/sources/Project.ts at its release tags: 3 in 2.0 release candidates, 4 in
// 2.x and 3.0, 5 in 3.1, 6 in 3.2 and later 3.x, 7 in 4.0 release candidates, 8 in 4.0 to 4.13, 9
// in 4.14 and 10 from 4.15. Another version is one this table has not seen.
var yarnBerryVersions = map[string]bool{"3": true, "4": true, "5": true, "6": true, "7": true,
	"8": true, "9": true, "10": true}

// parseYarn reads the packages of a yarn.lock. Yarn Classic (v1) and Yarn Berry (2 and later)
// both write an indentation-based file of one entry per header line, and a Berry file starts its
// own section with `__metadata:`, which is how the two are told apart. A file that has neither
// that section nor Classic's `# yarn lockfile v1` comment is not read. A line at column 0 that is
// not blank, not a comment and does not end with a colon, such as a header cut short, makes the
// file malformed, because the entry it starts would otherwise be lost without a count. In Berry, a
// line starting `? ` followed by a line containing only `:` is also a header, because Berry's
// stringifySyml writes a header longer than 1,024 characters that way. Classic never does.
func parseYarn(data []byte) parseResult {
	data = devclients.StripBOM(data)
	berry := false
	// The marker is compared without converting each line to a string, so this pass allocates
	// nothing.
	for rest := data; len(rest) > 0 && !berry; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		berry = string(bytes.TrimSuffix(line, []byte("\r"))) == yarnBerryMarker
	}
	var entries []*yarnEntry
	declared := ""
	sawClassicMarker, sawContent := false, false
	var current *yarnEntry
	inDependencies, inMetadata := false, false
	malformedLine := 0
	// Berry writes a header longer than 1,024 characters as a YAML explicit key, `? header` with
	// `:` alone on the next line. explicitLine is the line of such a header until that `:` is read.
	explicitHeader, explicitLine := "", 0
	// Past maxRecordsPerFile records the scan reads on, for Classic's comment and Berry's
	// metadata, without keeping another entry. An entry's dependencies are kept, at most
	// maxRecordsPerFile of them, until the entry closes, because its resolution can come after
	// them. Only a workspace entry's are then kept, each counted as a declared name. Once the
	// declared names are spent, later entries are still read, with no descriptors or dependencies
	// kept, and the result is truncated because their relationships can be incomplete.
	var budget recordBudget
	// classicKeys counts the Classic descriptors kept as keys.
	classicKeys := 0
	flush := func() {
		if current != nil && budget.record() {
			if _, spec, ok := splitDescriptor(current.resolution); ok &&
				strings.HasPrefix(spec, "workspace:") {
				for index := range current.dependencies {
					if !budget.name() {
						current.dependencies = current.dependencies[:index]
						break
					}
				}
				if current.moreDependencies {
					budget.namesSpent = true
				}
			} else {
				current.dependencies = nil
			}
			entries = append(entries, current)
		}
		current, inDependencies = nil, false
	}
	forEachLine(data, func(number int, line string) bool {
		trimmed := strings.TrimSpace(line)
		// Classic writes the marker as a line of its own (stringify.js in yarnpkg/yarn), and its
		// reader refuses a version above 1, so `# yarn lockfile v10` is not the marker.
		if line == yarnClassicMarker {
			sawClassicMarker = true
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		sawContent = true
		if explicitLine > 0 {
			// The line after a Berry `? header` is `:` alone, and the entry's fields follow it.
			if line != ":" {
				malformedLine = explicitLine
				return false
			}
			explicitLine = 0
			if !budget.recordsSpent {
				current = yarnHeader(explicitHeader, &budget, &classicKeys, berry)
			}
			return true
		}
		if line[0] != ' ' {
			flush()
			inMetadata = line == yarnBerryMarker
			if header, explicit := strings.CutPrefix(line, "? "); explicit && berry {
				if !yarnHeaderQuoted(header) {
					malformedLine = number
					return false
				}
				explicitHeader, explicitLine = header, number
				return true
			}
			before, found := strings.CutSuffix(line, ":")
			if !found || !yarnHeaderQuoted(before) {
				malformedLine = number
				return false
			}
			if !inMetadata && !budget.recordsSpent {
				current = yarnHeader(before, &budget, &classicKeys, berry)
			}
			return true
		}
		if inMetadata {
			if key, value, _ := splitKeyValue(trimmed); key == "version" {
				declared = value
			}
			return true
		}
		if current == nil {
			return true
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent >= 4 {
			// js-yaml refuses a quoted key or value that does not close, as for an entry's fields.
			if inDependencies && berry && !yarnDependencyQuoted(trimmed) {
				malformedLine = number
				return false
			}
			if inDependencies && berry && budget.namesSpent {
				return true
			}
			if inDependencies && berry && len(current.dependencies) < maxRecordsPerFile {
				name, spec, _ := splitKeyValue(trimmed)
				current.dependencies = append(current.dependencies, yarnDescriptor(name, spec))
			} else if inDependencies && berry {
				current.moreDependencies = true
			}
			return true
		}
		inDependencies = false
		// Classic writes `key "value"` and Berry writes `key: value`.
		key, value, _ := strings.Cut(trimmed, " ")
		key = strings.TrimSuffix(key, ":")
		// A quoted value must close where the line ends: Classic's tokenizer and Berry's js-yaml
		// both refuse a quote that does not close.
		if yarnEntryFields[key] && !yarnValueQuoted(value) {
			malformedLine = number
			return false
		}
		value = unquote(value)
		switch key {
		case "name":
			current.packageName = value
		case "version":
			current.version = value
		case "resolved":
			current.resolved = value
		case "integrity":
			current.integrity = value
		case "resolution":
			current.resolution = value
		case "checksum":
			current.checksum = true
		case "dependencies":
			// js-yaml with `json: true`, which Berry's parseSyml uses, keeps the last value of a
			// repeated key, so a later `dependencies` map replaces an earlier one.
			inDependencies = true
			current.dependencies, current.moreDependencies = current.dependencies[:0], false
		}
		return true
	})
	flush()
	if explicitLine > 0 {
		malformedLine = explicitLine
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	keyCapped := slices.ContainsFunc(entries, func(entry *yarnEntry) bool { return entry.keysPartial })
	entries = yarnLastEntries(entries)
	var result parseResult
	switch {
	case !berry && sawContent && !sawClassicMarker:
		return parseResult{Malformed: true}
	case !berry:
		result = yarnClassicResult(entries)
	case !validLockfileVersion(declared):
		return parseResult{Malformed: true}
	case !yarnBerryVersions[declared]:
		return parseResult{Unsupported: true}
	default:
		result = yarnBerryResult(declared, entries)
	}
	budget.mark(&result)
	if keyCapped {
		result.KeyLimit = maxYarnClassicKeys
	}
	return result
}

// yarnHeader reads an entry's header, such as `"@scope/pkg@npm:^1.0.0", "@scope/pkg@npm:^1.1.0"`
// in Classic or `"lodash@npm:^4.17.21, my-lodash@npm:lodash@^4.17.21"` in Berry, which quotes the
// whole list. The first descriptor names the entry: an alias, `alias@npm:real@^1.0.0`, names the
// package it resolves to. Every descriptor is kept, because a workspace's declaration is one of
// them, the alias included. Each is kept with the workspace its `::locator=` parameter names, as
// splitLocator reads it. A header whose first descriptor has no name yields an entry with none,
// which is dropped and counted when it closes. In Berry each descriptor kept is a declared name,
// and descriptors past the budget are not kept, although the first still names the entry. Classic
// records no declarations, so its descriptors are kept only as the entry's keys, counted in
// classicKeys. Berry's
// stringifySyml quotes the whole list as one JSON string, so a quoted Berry header is decoded
// before it is split, as a dependency's range is decoded. js-yaml decodes a single-quoted header
// to the same key, so one is decoded too.
func yarnHeader(header string, budget *recordBudget, classicKeys *int, berry bool) *yarnEntry {
	entry := &yarnEntry{}
	decoded := false
	if item, rest := cutFlowItem(header); berry && rest == "" && (strings.HasPrefix(item, `"`) ||
		strings.HasPrefix(item, "'")) {
		header, decoded = unquote(item), true
	}
	if berry {
		entry.keys = []string{strings.TrimSpace(header)}
	}
	for index := 0; header != ""; index++ {
		var descriptor string
		if berry {
			// Berry's setupResolutions splits a key at each comma with any spaces around it
			// (MULTIPLE_KEYS_REGEXP in Project.ts), so `a@npm:1.0.0,b@npm:1.0.0` is two.
			descriptor, header = header, ""
			if separator := yarnKeySeparatorRe.FindStringIndex(descriptor); separator != nil {
				descriptor, header = descriptor[:separator[0]], descriptor[separator[1]:]
			}
			if !decoded {
				descriptor = strings.Trim(strings.TrimSpace(descriptor), `"'`)
			}
		} else {
			// Classic quotes each descriptor that needs it, so a ", " in one is part of it.
			descriptor, header = cutFlowItem(header)
			descriptor = unquote(strings.TrimSpace(descriptor))
		}
		name, spec, ok := splitDescriptor(descriptor)
		if ok && index == 0 {
			entry.name, entry.spec = realName(name, spec), spec
		}
		if !berry {
			// Classic's parse.js assigns the entry to each descriptor as a key. Classic records no
			// declarations, so the keys use no name budget and have their own cap.
			if *classicKeys >= maxYarnClassicKeys {
				entry.keysPartial = true
				break
			}
			*classicKeys++
			entry.keys = append(entry.keys, descriptor)
			continue
		}
		if !ok {
			continue
		}
		if !budget.name() {
			break
		}
		base, workspace := splitLocator(spec)
		entry.descriptors = append(entry.descriptors,
			yarnDeclaration{descriptor: yarnDescriptor(name, base), workspace: workspace})
	}
	return entry
}

// yarnKeySeparatorRe is Berry's MULTIPLE_KEYS_REGEXP, which separates the descriptors of a key.
var yarnKeySeparatorRe = regexp.MustCompile(` *, *`)

// maxYarnClassicKeys bounds the Classic descriptors kept as keys, four times maxRecordsPerFile,
// because a monorepo's header can list a range for each of its 81 workspaces. Past it the result's
// KeyLimit is set, and an entry whose descriptors were not all kept is never dropped.
const maxYarnClassicKeys = 4 * maxRecordsPerFile

// yarnEntryFields are the fields of an entry the scanner reads a value from.
var yarnEntryFields = map[string]bool{"version": true, "resolved": true, "integrity": true,
	"resolution": true, "checksum": true, "name": true}

// yarnValueQuoted reports whether a field's value is unquoted or one quoted scalar that closes at
// its end. The spaces before it are not part of it, as unquote removes them and Classic's
// tokenizer and js-yaml skip them.
func yarnValueQuoted(value string) bool {
	value = strings.TrimLeft(value, " ")
	if value == "" || (value[0] != '"' && value[0] != '\'') {
		return true
	}
	_, rest := cutFlowItem(value)
	return rest == "" && yarnHeaderQuoted(value)
}

// yarnDependencyQuoted reports whether a Berry dependency line's key and value are each unquoted
// or one quoted scalar that closes, the key before its colon and the value at the line's end.
func yarnDependencyQuoted(line string) bool {
	// A quoted key that does not close, or is not followed by a colon and a space, a tab or the
	// line's end, is refused, as js-yaml refuses a value right after a block mapping's colon.
	_, value, ok := splitKeyRaw(line)
	if !ok {
		return line[0] != '"' && line[0] != '\''
	}
	return yarnValueQuoted(value)
}

// yarnLastEntries keeps, of the entries Yarn reads under one key, only the last, as Berry's
// parseSyml, which loads with js-yaml's `json: true`, keeps the last value of a repeated key
// (syml.ts in yarnpkg/berry), and Classic's parse.js assigns each key in order (yarnpkg/yarn). So
// an entry is dropped when a later one has its Berry header, or every one of its Classic
// descriptors, and kept when the name budget kept only some of them. The order of the entries
// kept is unchanged. Berry's Project.ts then maps each descriptor of each key to that key's
// resolution, in the order the keys first appear, as a repeated key keeps its first place in the
// object js-yaml builds, so a descriptor two Berry headers list belongs to the entry of the later
// one, and is removed from the descriptors of the earlier one, which a declaration of it does not
// make direct.
func yarnLastEntries(entries []*yarnEntry) []*yarnEntry {
	last := make(map[string]int, len(entries))
	first := make(map[string]int, len(entries))
	for index, entry := range entries {
		for _, key := range entry.keys {
			if _, seen := last[key]; !seen {
				first[key] = index
			}
			last[key] = index
		}
	}
	// Classic records no descriptors, so only Berry entries, each with its header as its one key,
	// take part.
	owner := make(map[yarnDeclaration]*yarnEntry)
	for index, entry := range entries {
		if len(entry.keys) == 1 && first[entry.keys[0]] == index {
			survivor := entries[last[entry.keys[0]]]
			for _, descriptor := range survivor.descriptors {
				owner[descriptor] = survivor
			}
		}
	}
	for _, entry := range entries {
		entry.descriptors = slices.DeleteFunc(entry.descriptors, func(descriptor yarnDeclaration) bool {
			return owner[descriptor] != entry
		})
	}
	kept := entries[:0]
	for index, entry := range entries {
		keep := entry.keysPartial || len(entry.keys) == 0
		for _, key := range entry.keys {
			keep = keep || last[key] == index
		}
		if keep {
			kept = append(kept, entry)
		}
	}
	return kept
}

// yarnHeaderQuoted reports whether every item of a header, split at a comma and space outside a
// quoted scalar, is either unquoted, not starting with a quote, or one quoted scalar that closes
// at its end. An unquoted item can end with a quote, as Classic's tokenizer (parse.js in
// yarnpkg/yarn) and js-yaml's plain scalars both read it. Berry's stringifySyml writes the whole list as one JSON string
// when it needs quotes (syml.ts in yarnpkg/berry), and Classic's stringify.js quotes each
// descriptor that needs it, so a quote that does not close where the item ends is a header
// neither wrote.
func yarnHeaderQuoted(header string) bool {
	for header != "" {
		var item string
		item, header = cutFlowItem(header)
		item = strings.TrimSpace(item)
		if item == "" || (item[0] != '"' && item[0] != '\'') {
			continue
		}
		quote, closed := item[0], -1
		for index := 1; index < len(item) && closed < 0; index++ {
			switch {
			case quote == '"' && item[index] == '\\':
				index++
			case quote == '\'' && item[index] == '\'' && index+1 < len(item) && item[index+1] == '\'':
				index++
			case item[index] == quote:
				closed = index
			}
		}
		if closed != len(item)-1 {
			return false
		}
	}
	return true
}

// splitLocator returns a header's range without the `::locator=` parameter Yarn Berry appends to a
// range with a relative path, such as `portal:../foo::locator=app%40workspace%3A.`, and the
// locator of the package the path is relative to, decoded: `app@workspace:.`. A workspace's
// declaration of the range, `foo: "portal:../foo"`, does not include it. A range with another
// parameter after the locator, or a locator that does not decode, is returned unchanged with no
// locator.
func splitLocator(spec string) (string, string) {
	before, locator, found := strings.Cut(spec, "::locator=")
	if !found || strings.Contains(locator, "&") {
		return spec, ""
	}
	decoded, err := url.PathUnescape(locator)
	if err != nil {
		return spec, ""
	}
	return before, decoded
}

// yarnDescriptor writes a name and range as `name@range`, with a leading `npm:` of the range
// removed, because a workspace's `lodash: ^4.17.21` and a header's `lodash@npm:^4.17.21` are one
// declaration.
func yarnDescriptor(name, spec string) string {
	return name + "@" + strings.TrimPrefix(spec, "npm:")
}

// yarnClassicResult lists the entries of a Classic lockfile. Classic records no depType and no
// direct dependencies, so neither is reported. An entry's `name` field, which Classic writes when
// the package's own name is not the one its descriptor names, as for a tarball or git dependency
// declared under another name, is its name. An entry with no `resolved` is fetched from where
// its header's range says: local for a `file:`, `link:` or `portal:` range, and remote otherwise.
// An http or https `resolved` location that Classic clones as a git repository is git, and its
// commit fragment keeps two commits apart. An entry from a source other than a registry records its
// package.json's version, and one that is not a semantic version is skipped without a count.
func yarnClassicResult(entries []*yarnEntry) parseResult {
	gathered := newCollector("1")
	for _, entry := range entries {
		if classicNonRegistry(entry) && !versionRe.MatchString(entry.version) {
			continue
		}
		name := entry.name
		if entry.packageName != "" {
			name = entry.packageName
		}
		found := candidate{name: name, version: entry.version, resolved: entry.resolved,
			kind: kindRemote, integrity: entry.integrity}
		if entry.resolved == "" && localSpec(entry.spec) {
			// The range names the directory, so two directories are two entries, and it is checked
			// as the location, so a credential format in it is counted.
			found.kind, found.identity = kindLocal, locationIdentity(entry.spec)
			found.resolved = entry.spec
		}
		if classicLocalPath(entry.resolved) {
			// The path is checked as a `file:` location, and keys the entry as one.
			found.kind, found.resolved = kindLocal, "file:"+entry.resolved
		}
		if classicGitURL(entry.resolved) {
			found.kind = kindGit
		}
		gathered.add(found)
	}
	return gathered.finish()
}

// classicLocalPath reports whether a resolved location is a path on this disk with no scheme,
// which Classic's TarballResolver writes for a range that names a tarball by its path, such as
// `./vendor/foo-1.0.0.tgz` or `vendor/foo-1.0.0.tgz`, followed by `#` and the tarball's hash
// (tarball-resolver.js in yarnpkg/yarn), an absolute Windows path with its drive letter included.
func classicLocalPath(location string) bool {
	if len(location) > 2 && location[1] == ':' && (location[2] == '\\' || location[2] == '/') &&
		(location[0]|0x20 >= 'a' && location[0]|0x20 <= 'z') {
		return true
	}
	scheme, _, hasScheme := strings.Cut(location, ":")
	return location != "" && (!hasScheme || strings.ContainsAny(scheme, "/#"))
}

// classicGitHosts are the hosts on which Yarn Classic takes a URL of an owner and a repository
// for a git repository.
var classicGitHosts = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.com": true,
	"bitbucket.org": true}

// classicGitURL reports whether an http or https location is a git repository by the rule Yarn
// Classic's GitResolver.isVersion applies (git-resolver.js in yarnpkg/yarn), which writes such a
// repository's `resolved` as the URL and `#<commit>`: a path that ends in `.git`, or a path of
// exactly two segments on one of classicGitHosts. A `git:`, `git+` or `ssh:` location, which
// isVersion also takes, is git by its scheme already.
func classicGitURL(location string) bool {
	scheme, _, _ := strings.Cut(location, ":")
	if scheme = strings.ToLower(scheme); scheme != "http" && scheme != "https" {
		return false
	}
	beforeFragment, _, _ := strings.Cut(location, "#")
	if strings.HasSuffix(beforeFragment, ".git") {
		return true
	}
	parsed, err := url.Parse(location)
	if err != nil || !classicGitHosts[strings.ToLower(parsed.Hostname())] {
		return false
	}
	segments := 0
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment != "" {
			segments++
		}
	}
	return segments == 2
}

// classicNonRegistry reports whether a Classic entry comes from a source other than a registry:
// its resolved location has a scheme other than http and https, or its range names a protocol
// other than npm's alias, such as `file:`, `git+https:` or `https:`, or has a slash, as a path or
// an `owner/repo` shorthand does and a registry range or tag never does.
func classicNonRegistry(entry *yarnEntry) bool {
	if nonRegistry(entry.resolved) {
		return true
	}
	if strings.HasPrefix(entry.spec, "npm:") {
		return false
	}
	return strings.ContainsAny(entry.spec, ":/")
}

// localSpec reports whether a range names a directory on this disk.
func localSpec(spec string) bool {
	for _, protocol := range []string{"file:", "link:", "portal:"} {
		if strings.HasPrefix(spec, protocol) {
			return true
		}
	}
	return false
}

// yarnBerryResult lists the entries of a Berry lockfile. The `resolution` names the locator the
// entry resolves to, so an aliased dependency has its real name, and its protocol says where the
// package comes from. A `workspace:` locator is the project or one of its workspace members, not a
// dependency. An entry is direct when one of its header's descriptors is a `name: range` its
// `dependencies` declare, direct_root for the locator `workspace:.`, the root workspace, and
// direct_workspace for any other. The range picks one entry, so another version of the same package
// is not direct, and so is the range of a dependency name that a workspace's `dependencies` list
// before a later range of that name. A descriptor bound to a workspace by `::locator=` is a declaration of that
// workspace only, because its relative path is relative to that workspace's directory. Berry's
// `checksum` is of Yarn's cache archive rather than of the registry tarball, so it is recorded and
// never reported. An `npm:` locator with parameters, such as `::__archiveUrl=`, is its own entry,
// apart from the plain locator at the same version, and the parameters are never reported. The
// archive URL is where the tarball is fetched from, so it is checked as the entry's location. A
// `patch:` locator is its own entry, apart from another patch of the same version. An entry from a
// source other than a registry, a patch of one included, records its package.json's version, and
// one that is not a semantic version is skipped without a count.
func yarnBerryResult(declared string, entries []*yarnEntry) parseResult {
	gathered := newCollector(declared)
	direct := make(map[yarnDeclaration]string)
	for _, entry := range entries {
		if _, spec, ok := splitDescriptor(entry.resolution); ok && strings.HasPrefix(spec, "workspace:") {
			relationship := relationshipDirectWorkspace
			if spec == "workspace:." {
				relationship = relationshipDirectRoot
			}
			// Berry's parseSyml loads with js-yaml's `json: true`, which keeps the last value of a
			// repeated key, so of a dependency name the map repeats only the last range declares.
			last := make(map[string]int, len(entry.dependencies))
			for index, dependency := range entry.dependencies {
				name, _, _ := splitDescriptor(dependency)
				last[name] = index
			}
			for index, dependency := range entry.dependencies {
				if name, _, ok := splitDescriptor(dependency); ok && last[name] != index {
					continue
				}
				// A declaration matches an unbound descriptor, and one bound to this workspace.
				unbound, bound := yarnDeclaration{dependency, ""}, yarnDeclaration{dependency, entry.resolution}
				for _, declared := range []yarnDeclaration{unbound, bound} {
					if relationshipRank[relationship] > relationshipRank[direct[declared]] {
						direct[declared] = relationship
					}
				}
			}
		}
	}
	for _, entry := range entries {
		name, spec, ok := splitDescriptor(entry.resolution)
		if !ok {
			gathered.drop()
			continue
		}
		found := candidate{name: name, version: entry.version, checksumOnly: entry.checksum}
		if len(direct) > 0 {
			found.relationship = relationshipIndirect
			// An aliased dependency is declared under the alias, which can be any descriptor in
			// the header, not only the first.
			for _, declaredAs := range entry.descriptors {
				if relationshipRank[direct[declaredAs]] > relationshipRank[found.relationship] {
					found.relationship = direct[declaredAs]
				}
			}
		}
		switch protocol, _, _ := strings.Cut(spec, ":"); protocol {
		case "workspace", "virtual":
			continue
		case "npm":
			found.kind = kindRemote
			if strings.Contains(spec, "::") {
				found.identity = locationIdentity(spec)
				found.resolved, found.locationUnread = yarnArchiveURL(spec)
			}
		case "patch":
			// The patched locator is URL-encoded, so a registry one has `@npm%3A` after its name.
			if !strings.Contains(spec, "@npm%3A") && !versionRe.MatchString(entry.version) {
				continue
			}
			// The locator names the patch file and its hash, so two patches of one version are
			// two entries.
			found.identity = locationIdentity(spec)
		default:
			if !versionRe.MatchString(entry.version) {
				continue
			}
			found.resolved = spec
			// Berry writes a git dependency fetched over http or https with a commit fragment, and
			// one over git, ssh or a `git+` scheme is git by its scheme.
			if (protocol == "http" || protocol == "https") && yarnGitCommit(spec) {
				found.kind = kindGit
			}
		}
		gathered.add(found)
	}
	return gathered.finish()
}

// yarnGitCommit reports whether a locator's fragment names a git commit, as a git dependency
// fetched over https does. Yarn writes the fragment with querystring.stringify of the extra
// parameters followed by `commit` (resolveUrl in plugin-git's gitUtils.ts in yarnpkg/berry), so
// `#workspace=packages%2Fa&commit=<hash>` names one too, and the fragment is read as a query.
func yarnGitCommit(locator string) bool {
	_, fragment, found := strings.Cut(locator, "#")
	if !found {
		return false
	}
	values, _ := url.ParseQuery(fragment)
	return values.Has("commit")
}

// yarnArchiveURL returns the `__archiveUrl` parameter of an `npm:` locator, which Yarn adds when a
// tarball is not at the registry's usual path, or "" when there is none. Yarn writes a locator's
// parameters with querystring.stringify and reads them with querystring.parse (structUtils.ts in
// yarnpkg/berry), so the value is decoded as a query value, `+` as a space. A value that does not
// decode is returned as "" with unread true, so the entry is listed with no host and the value
// is counted as dropped.
func yarnArchiveURL(locator string) (archiveURL string, unread bool) {
	_, params, _ := strings.Cut(locator, "::")
	for params != "" {
		var param string
		param, params, _ = strings.Cut(params, "&")
		if value, found := strings.CutPrefix(param, "__archiveUrl="); found {
			decoded, err := url.QueryUnescape(value)
			if err != nil {
				return "", true
			}
			return decoded, false
		}
	}
	return "", false
}
