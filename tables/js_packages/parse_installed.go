package js_packages

import (
	"bytes"
	"encoding/json"
	"errors"
	"hash/maphash"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// The install records of Yarn Berry. npm's hidden lockfile and pnpm's node_modules/.pnpm/lock.yaml
// have their lockfile's layout and are read by its parser. Yarn's records name each package by a
// locator, `name@reference`, which these functions read. Neither Yarn record has an integrity
// record, a dependency type or an install-script mark.

// yarnStateVersion is the only `__metadata` version of .yarn-state.yml Yarn writes. Yarn discards a
// state file of a later version, so this table does not read one either.
const yarnStateVersion = "1"

// parseYarnState reads node_modules/.yarn-state.yml, which Yarn Berry's node-modules linker writes
// after an install. The file is YAML in the one layout Yarn writes, read by a line scanner as
// yarn.lock is: comments, a `__metadata:` section with `version: 1`, then one entry per installed
// package, keyed by its locator at column 0, such as `"lodash@npm:4.17.21":`, and its
// `locations:`, `aliases:` and `bin:` indented below, whose values are not read. A key at column 0
// that does not end the line with a colon, a double-quoted key that is not a JSON string, a tab in
// indentation, which js-yaml 3.14.1 reads, and an entry with no `locations:` line followed by at
// least one `- ` item make the file unmodeled, because Yarn's writeInstallState writes that list for every entry and its
// findInstallState maps over it (NodeModulesLinker.ts in yarnpkg/berry). A locator repeated
// among those kept makes the file unmodeled too, at the repeat. A single-quoted key, which Yarn's
// writer never writes, is read as yarnStateKey reads it, so the entry is counted as dropped and is
// not taken as a repeat of the locator written plain or double-quoted. Past maxRecordsPerFile entries
// the scan reads on, for the metadata and the checks, without keeping another locator, and the
// result is truncated.
func parseYarnState(data []byte) parseResult {
	// NodeModulesLinker reads the file with parseSyml too (findInstallState at
	// @yarnpkg/cli/4.9.2), which reads one whose leading comments end in Classic's marker comment
	// with its own grammar, not js-yaml, so such a file is not modeled.
	if marker := yarnLegacyMarkerLine(data); marker > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: marker}
	}
	data = devclients.StripBOM(data)
	// js-yaml refuses a NUL anywhere in the file, a comment included, and a control character
	// in a scalar (yamlUnprintableLine), which the scan would skip or read as text, so such a
	// file is not modeled.
	if line := yamlUnprintableLine(data); line > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	var (
		declared                string
		sawMetadata, inMetadata bool
		locators                []string
		// keyed holds the locators kept, so a repeated one is found.
		keyed         = make(map[string]bool)
		malformedLine int
		budget        recordBudget
		// entryLine is the line of the current entry's key, until a `locations:` item under it is
		// read, and inLocations is set under its `locations:` line.
		entryLine   int
		inLocations bool
		// inEntry is set from an entry's key to the next line at column 0, and sawLocations once
		// that entry has a `locations` key. unmodeledLine is the line of a form Yarn's writer
		// does not emit and js-yaml can read: a second `locations` key in one entry, or a
		// location item at another indentation than four spaces.
		inEntry, sawLocations bool
		unmodeledLine         int
		// fieldIndent is the indentation of the current entry's first field, or -1 before it.
		fieldIndent = -1
		// entryField is the current entry's `bin` or `aliases` field, or empty under any other,
		// and binKeyLine the line of a `bin` location key until a deeper line gives it a value.
		entryField string
		binKeyLine int
		// binLocation reports a `bin` location key seen in the current `bin` field, which the
		// links under it at six spaces need.
		binLocation bool
		// metadataIndent is the indentation of the first key under `__metadata`, or -1 before it.
		metadataIndent = -1
		// explicitLine is the line of an explicit `? __metadata` key until the `:` line after it,
		// and undecidedLine the line of an explicit key in a form this scan does not read.
		explicitLine, undecidedLine int
	)
	comments := 0
	// bareItemLine is the line of a `locations` item that is a dash alone, until the next
	// content line decides it. nullItemLine is that line once the next line leaves the item null,
	// until the entry ends: parseSyml keeps the last of a repeated `locations` key, so a later
	// one in the entry replaces the list that holds it.
	bareItemLine, nullItemLine := 0, 0
	// versionOpen is set on a metadata `version:` line with no value, until the next content line.
	versionOpen := false
	// versionLine is the line of the last metadata `version` read, and metadataLine the line of
	// the last `__metadata` key.
	versionLine, metadataLine := 0, 0
	// sawContent is set once a line that is not blank or a comment is read.
	sawContent := false
	nesting := newYAMLNesting(&budget)
	forEachLine(data, func(number int, line string) bool {
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE).
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		// js-yaml 3.14.1 reads the root mapping at the column of its first line, indented
		// included (readDocument), which Yarn never writes, so an indented first line is not
		// modeled rather than skipped with the entries under it.
		if !sawContent && line[0] == ' ' {
			unmodeledLine = number
			return false
		}
		sawContent = true
		// js-yaml reads a bare location dash's item from a deeper next line, which Yarn reads
		// and never writes, so the file is not modeled, and with none the item is null, which
		// Yarn's path join throws for, so the file is malformed.
		if bareItemLine > 0 {
			if len(line)-len(strings.TrimLeft(line, " ")) > 4 {
				unmodeledLine = bareItemLine
				return false
			}
			nullItemLine, bareItemLine = bareItemLine, 0
		}
		// stringifySyml writes a key longer than 1,024 characters as `? key` at column 0 with `:`
		// alone on the next line, and only `? __metadata` is read in that form. Any other explicit
		// key, such as a long locator's, a tab in either line, or another line after the key,
		// leaves the file undecided, as js-yaml may read it.
		if explicitLine > 0 && !yamlExplicitValueRead(line, 0) {
			undecidedLine = explicitLine
			return false
		}
		if yamlExplicitKey(line) {
			key, _, _ := scanYAMLLine(line)
			if !yamlExplicitKeyRead(line, 0) || yarnQuotedOrPlain(key[len("? "):]) != "__metadata" {
				undecidedLine = number
				return false
			}
		}
		// A line with only Unicode spaces is a plain scalar, which Yarn never writes. js-yaml 4
		// refuses a tab in a block collection's indentation, but js-yaml 3.14.1, which Yarn 4.9.2
		// reads the file with (parseSyml in syml.ts), counts only the spaces before it, so a tab
		// there is a form Yarn's writer never emits, and not modeled.
		if strings.TrimFunc(trimmed, javascriptSpace) == "" {
			unmodeledLine = number
			return false
		}
		if strings.TrimLeft(line, " ")[0] == '\t' {
			unmodeledLine = number
			return false
		}
		// A comment after a line's content, which Yarn never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// js-yaml reads spaces and tabs at a line's end as separation, after a key's colon too,
		// and ends a plain key before the spaces and tabs ahead of its colon (readPlainScalar), so
		// `__metadata: ` and `a@npm:1.0.0 :` are the keys Yarn writes without them.
		line = strings.TrimRight(line, " \t")
		// Yarn writes no anchor, alias or tag (scanYAMLLine), which js-yaml reads, so a line with
		// one is not modeled.
		if property {
			unmodeledLine = number
			return false
		}
		// Yarn writes a string that is not plain as JSON (stringifySyml in syml.ts), never as a
		// block scalar, whose content lines could otherwise pose as locations, so one is not
		// modeled. An explicit key's value, after `: `, is checked as the line's.
		field, compact := cutSeparator(trimmed)
		if !compact {
			field = trimmed
		}
		item, dash := yamlSequenceItem(field)
		if _, raw, separated := splitKeyRaw(item); separated || dash >= 0 || compact {
			if !separated {
				raw = item
			}
			if _, block := yamlBlockHeader(raw); block {
				unmodeledLine = number
				return false
			}
		}
		// Yarn writes no document marker, and js-yaml reads content after the first `---` before
		// any content as the document's and refuses it elsewhere (readDocument at 4.1.0), so such
		// a line is not modeled.
		if yamlSeparatorLine(line) {
			unmodeledLine = number
			return false
		}
		// The line after an explicit key is `:` alone, at column 0.
		if explicitLine > 0 && strings.TrimRight(line, " ") != ":" {
			undecidedLine = explicitLine
			return false
		}
		// js-yaml nests the file's block collections by column, so a line at a column no open
		// collection takes, such as a field dedented below the entry's others or a key under a
		// location item, is refused, and a line it folds into a plain item, which Yarn never
		// writes, is not modeled.
		// yamlNesting's only malformed line is one with a tab before a block collection on it,
		// such as `-\ta: 1`, which js-yaml 3.14.1 reads, so it is not modeled either.
		verdict, child := nesting.line(nesting.shapeOf(trimmed, len(line)-len(strings.TrimLeft(line, " ")),
			yamlExplicitKey(line)))
		if verdict != yamlNestingRead {
			unmodeledLine = number
			return false
		}
		// Yarn writes a quoted scalar or a flow collection on one line, so a line with one still
		// open at its end is not modeled, and one yamlLineVerdict refuses is malformed. It is
		// checked after yamlNesting, because js-yaml 3.14.1 reads a line it folds into a plain
		// scalar as text (readPlainScalar), a quote or a bad escape on it included.
		switch yamlLineVerdict(trimmed) {
		case yamlNestingMalformed:
			malformedLine = number
			return false
		case yamlNestingRefused, yamlNestingUnmodeled:
			unmodeledLine = number
			return false
		}
		// js-yaml reads the metadata version from the line after its key, which Yarn never writes.
		if openVersion := versionOpen; openVersion && child {
			unmodeledLine = number
			return false
		}
		versionOpen = false
		if line[0] != ' ' {
			// Yarn's path join throws for a null location the entry kept (nullItemLine).
			if nullItemLine > 0 {
				unmodeledLine = nullItemLine
				return false
			}
			if entryLine > 0 {
				unmodeledLine = entryLine
				return false
			}
			// A bin location with nothing deeper is null, which findInstallState throws for.
			if binKeyLine > 0 {
				unmodeledLine = binKeyLine
				return false
			}
			// js-yaml ends a plain key at its first colon before white space or the line's end,
			// and refuses a value on an entry's key line, so the key is the line before its last
			// character only when that colon is the first separator, as in `a@npm:1.0.0::`, whose
			// key keeps its own colon, and not in `a@npm:1.0.0: :`, which is refused. The trim
			// above only turns a separator before trailing white space into one at the end.
			_, raw, separated := splitKeyRaw(line)
			key, found := strings.CutSuffix(line, ":")
			key, found = strings.TrimRight(key, " \t"), found && separated && raw == ""
			// js-yaml reads `? __metadata` as the same key, so it is read as `__metadata:` is.
			if explicitLine > 0 {
				key, found, explicitLine = "__metadata", true, 0
			} else if yamlExplicitKey(line) {
				explicitLine = number
				return true
			}
			inMetadata = found && yarnQuotedOrPlain(key) == "__metadata"
			sawMetadata = sawMetadata || inMetadata
			// Yarn reads the file with parseSyml, whose js-yaml `json` option keeps the last of a
			// repeated key, quoted or not, so a later `__metadata` replaces the version before it.
			if inMetadata {
				declared, inLocations, metadataIndent, inEntry = "", false, -1, false
				versionLine, metadataLine = 0, number
				return true
			}
			// A line with no key, which yamlNesting refuses after a key, makes the file a scalar,
			// whose `__metadata` Yarn's findInstallState throws for. A value on the key's line,
			// such as a flow mapping, which Yarn reads, and a double-quoted key that is no JSON string,
			// such as one with a YAML-only escape, which js-yaml reads, are forms Yarn's writer
			// does not emit, so they are not modeled.
			if !separated {
				unmodeledLine = number
				return false
			}
			locator, ok := yarnStateKey(key)
			if !found || !ok {
				unmodeledLine = number
				return false
			}
			// Yarn's writeInstallState writes each locator once, from a map keyed by it, and
			// parseSyml keeps the last entry of a repeated key, so a repeat is a hand edit Yarn
			// reads, and the file is not modeled rather than read as one entry or the other.
			if keyed[locator] {
				unmodeledLine = number
				return false
			}
			if budget.record() {
				locators, keyed[locator] = append(locators, locator), true
			}
			entryLine, inLocations, inEntry, sawLocations = number, false, true, false
			fieldIndent, entryField, binKeyLine, binLocation = -1, "", 0, false
			return true
		}
		if inEntry {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			// Yarn writes an entry's fields at two spaces, and js-yaml reads them at the column
			// of the first, so an entry whose first field is at another is one this scan does
			// not read, whose `locations` Yarn may still read.
			if fieldIndent < 0 {
				fieldIndent = indent
				if indent != 2 {
					unmodeledLine = number
					return false
				}
			}
			// Yarn writes each location at four spaces, and js-yaml also reads a list under
			// `locations:` at the key's indentation or deeper, whose items this scan does not
			// read, so the file is not modeled.
			if _, dash := yamlSequenceItem(trimmed); inLocations && indent != 4 &&
				(dash >= 0 || trimmed == "-") {
				unmodeledLine = number
				return false
			}
			// writeInstallState writes `locations` once per entry, and js-yaml keeps the last of a
			// repeated key whatever its spelling or value, which this scan does not decide.
			// splitKeyRaw decodes a quoted key, so the key is compared as decoded, and
			// `" locations "` is another key. A value on the key's line, such as a flow list,
			// which Yarn reads, is not one this scan reads.
			if key, raw, separated := splitKeyRaw(trimmed); indent == 2 && separated &&
				key == "locations" {
				if sawLocations || raw != "" {
					unmodeledLine = number
					return false
				}
				sawLocations = true
			}
			// findInstallState calls Object.entries on each `bin` location's value, which throws
			// for a null or array one, and iterates `aliases` when it unrolls them, which throws for
			// a mapping, and hashes each alias, which throws for one that is no string
			// (NodeModulesLinker.ts at @yarnpkg/cli/4.9.2). writeInstallState writes `bin:` and
			// `aliases:` with no value, each alias as `- ` and a JSON string at four spaces, each
			// bin location as a JSON string key at four spaces, and each of its links as a JSON
			// string key, `: ` and a JSON string at six, so any other line under those keys, at any
			// indentation, and a bin location with no link under it, is not modeled.
			if (indent == 2 || indent == 4) && binKeyLine > 0 {
				unmodeledLine = binKeyLine
				return false
			}
			switch {
			case indent == 2:
				// An indentless sequence under `bin:` or `aliases:`, which js-yaml reads as its
				// value, is no form the writer writes.
				if entryField != "" && (yamlDashLine(trimmed) || trimmed == "-") {
					unmodeledLine = number
					return false
				}
				entryField, binLocation = "", false
				if key, raw, separated := splitKeyRaw(trimmed); separated &&
					(key == "bin" || key == "aliases") {
					if raw != "" {
						unmodeledLine = number
						return false
					}
					entryField = key
				}
			case entryField == "":
			case entryField == "aliases":
				item, found := strings.CutPrefix(trimmed, "- ")
				if rest, ok := yarnStateJSONString(item); indent != 4 || !found || !ok || rest != "" {
					unmodeledLine = number
					return false
				}
			case indent == 4:
				if rest, ok := yarnStateJSONString(trimmed); !ok || rest != ":" {
					unmodeledLine = number
					return false
				}
				binKeyLine, binLocation = number, true
			default:
				rest, ok := yarnStateJSONString(trimmed)
				rest, separated := strings.CutPrefix(rest, ": ")
				if ok && separated {
					rest, ok = yarnStateJSONString(rest)
				}
				if indent != 6 || !binLocation || !ok || !separated || rest != "" {
					unmodeledLine = number
					return false
				}
				binKeyLine = 0
			}
		}
		if entryLine > 0 || inLocations {
			// Yarn writes `  locations:` and each location at four spaces as `- "path"`. js-yaml
			// reads the key with spaces or tabs before its colon, or quoted, as the same key
			// (readBlockMapping and readPlainScalar), and keeps the last of a repeated one, so
			// each spelling opens the list whose items are checked.
			key, colon := strings.CutSuffix(line, ":")
			switch {
			case colon && strings.HasPrefix(key, "  ") && len(key) > 2 && key[2] != ' ' &&
				yarnQuotedOrPlain(key[2:]) == "locations":
				inLocations = true
			case inLocations && (strings.HasPrefix(line, "    - ") || strings.HasPrefix(line, "    -\t") ||
				line == "    -"):
				// Yarn joins each location to the project path (findInstallState), which throws
				// for a value parseSyml does not read as a string, such as `[node_modules/a]`.
				// The end of the line is trimmed, so an empty item is `    -`, and js-yaml skips
				// spaces and tabs after the dash (readBlockSequence).
				// A bare dash is decided by the next content line (bareItemLine).
				if line == "    -" {
					bareItemLine, entryLine = number, 0
					return true
				}
				// An item js-yaml reads as no string, such as `[node_modules/a]`, `a: b` or `- a`,
				// is decided as a null one is, at the entry's end, since a later `locations` key
				// replaces the list that holds it. One that starts with a character no node
				// starts with is refused by js-yaml wherever it is.
				// Yarn joins a location to the project path and buildLocationTree throws for one
				// outside it (parseLocation in NodeModulesLinker.ts at 4.9.2), which its writer never
				// writes, so a string that may leave the project, by its text, is not modeled.
				if item := strings.TrimLeft(line[len("    -"):], " \t"); !yamlStringItem(item) {
					if nullItemLine == 0 {
						nullItemLine = number
					}
				} else if yarnStateLocationEscapes(yarnQuotedOrPlain(item)) {
					unmodeledLine = number
					return false
				}
				entryLine = 0
			default:
				inLocations = false
			}
			return true
		}
		// Only a version directly under `__metadata`, at the indentation of its first key, is the
		// file's, not one in a mapping nested below it.
		// js-yaml refuses a line under it shallower than its first key, or a line at that key's
		// indentation that is not a key, as parseYarn does.
		if inMetadata {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if metadataIndent < 0 {
				metadataIndent = indent
			}
			key, value, separated := splitKeyValue(trimmed)
			if indent < metadataIndent || indent == metadataIndent && !separated {
				unmodeledLine = number
				return false
			}
			// writeInstallState writes `version: 1` once, plain, at the section's column
			// (NodeModulesLinker.ts at @yarnpkg/cli/4.9.2), and parseSyml keeps the last of a
			// repeated key whatever its spelling, so a quoted or escaped `version`, or a
			// second one, is not modeled rather than read as the last.
			if key == "version" && indent == metadataIndent &&
				(versionLine > 0 || !strings.HasPrefix(trimmed, "version")) {
				unmodeledLine = number
				return false
			}
			if key == "version" && indent == metadataIndent {
				declared = value
				versionLine = number
				_, raw, _ := splitKeyRaw(trimmed)
				versionOpen = strings.TrimLeft(raw, " \t") == ""
			}
		}
		return true
	})
	for _, line := range []int{bareItemLine, nullItemLine, entryLine, binKeyLine} {
		if line > 0 && malformedLine == 0 && unmodeledLine == 0 {
			unmodeledLine = line
		}
	}
	if explicitLine > 0 && malformedLine == 0 {
		undecidedLine = explicitLine
	}
	if undecidedLine > 0 {
		return parseResult{Undecided: true, ErrorLine: undecidedLine}
	}
	if unmodeledLine > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: unmodeledLine}
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	// findInstallState reads `locatorState.__metadata.version` (NodeModulesLinker.ts at
	// @yarnpkg/cli/4.9.2), which throws only when `__metadata` is missing or null, as an empty
	// `__metadata:` is, so only those are malformed.
	if !sawMetadata || metadataIndent < 0 {
		return parseResult{Malformed: true}
	}
	// It discards the state only when `__metadata.version > STATE_FILE_VERSION`, 1, a JavaScript
	// comparison that reads the string js-yaml gives as a number, and reads the locators of any
	// other state, one whose version is missing, empty, `1.0`, `0` or text included, which Yarn
	// never writes, so such a state is not modeled. Only a version in the lockfile version grammar
	// above 1, such as `2` or `2.0`, is unsupported, and any other version Yarn reads as above 1,
	// such as `2000` or `1e2`, is not modeled either, which lists nothing either way.
	if declared != yarnStateVersion {
		if number, err := strconv.ParseFloat(declared, 64); validLockfileVersion(declared) &&
			err == nil && number > 1 {
			return parseResult{Unsupported: true}
		}
		line := versionLine
		if line == 0 {
			line = metadataLine
		}
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	gathered := newCollector(declared)
	seen := make(map[yarnLocator]bool, len(locators))
	for _, locator := range locators {
		name, reference, ok := splitDescriptor(locator)
		if !ok {
			gathered.drop()
			continue
		}
		// A repeat of a locator past the cap is the same key, so it cannot change a patch.
		addYarnLocator(gathered, seen, name, reference, nil, false)
	}
	budget.mark(&gathered.result)
	result := gathered.finish()
	result.CommentLines = comments
	return result
}

// yarnStateKey reads an entry's key: a JSON string, as Yarn writes it, or a bare locator. A JSON
// string with no escape is its text between the quotes, read without decoding, so a key costs no
// allocation. A key with an unpaired UTF-16 surrogate escape is refused. A single-quoted key is
// taken as a bare one, its quotes included, so its name fails the name grammar and the entry is
// counted as dropped.
func yarnStateKey(key string) (string, bool) {
	if !strings.HasPrefix(key, `"`) {
		return key, key != ""
	}
	if inner, closed := strings.CutSuffix(key[1:], `"`); closed && !strings.ContainsAny(inner, `"\`) {
		for index := 0; index < len(inner); index++ {
			if inner[index] < 0x20 {
				return "", false
			}
		}
		return inner, true
	}
	// js-yaml keeps an unpaired UTF-16 surrogate escape as a lone surrogate (charFromCodepoint in
	// loader.js at 3.14.1), which Go's decoder reads as U+FFFD, so two locators Yarn keeps apart
	// would be one, and such a key is refused.
	var locator string
	if !surrogatesPaired([]byte(key)) || json.Unmarshal([]byte(key), &locator) != nil {
		return "", false
	}
	return locator, true
}

// yarnStateJSONString reads the JSON string writeInstallState writes with JSON.stringify at the
// start of text, and returns the text after it, or false when text starts with no JSON string.
func yarnStateJSONString(text string) (string, bool) {
	if !strings.HasPrefix(text, `"`) {
		return "", false
	}
	for index := 1; index < len(text); index++ {
		switch text[index] {
		case '\\':
			index++
		case '"':
			var decoded string
			if json.Unmarshal([]byte(text[:index+1]), &decoded) != nil {
				return "", false
			}
			return text[index+1:], true
		}
	}
	return "", false
}

// yarnLocator is a locator's name and its reference without a virtual prefix.
type yarnLocator struct{ name, reference string }

// addYarnLocator lists the package a Yarn locator names, from its name and reference, by the yarn.lock parser's rules for a
// Berry `resolution`. A `virtual:<hash>#` prefix, which Yarn adds to each instance of a package
// with peer dependencies, is removed, and a locator already seen with or without it adds nothing.
// A `workspace:` reference is the project or a workspace member and is not listed. An `npm:`
// reference is the version, and a `patch:` of one is that version, patched, with the patched
// locator's kind as yarn.lock's patch entries have, and a `patch:` of another locator is the
// version patchedVersion reads. Any other reference, such as `link:`, `portal:`, `file:`, git or
// a URL, records no semantic version, so the entry is skipped without a count. An `npm:` reference with
// parameters, such as `::__archiveUrl=`, is its own entry, apart from the plain reference at the
// same version, and the parameters are never reported. The archive URL is checked as the entry's
// location, as in yarn.lock. direct maps a name and the reference a
// workspace declares, without its virtual prefix, to its relationship, or is nil when the record
// has no declarations. patchCut leaves every listed locator's patched NULL, for a record whose
// read stopped before a later entry could replace the locator with a patched or unpatched one.
func addYarnLocator(gathered *collector, seen map[yarnLocator]bool, name, reference string,
	direct map[string]string, patchCut bool) {
	// A name longer than a package name can be is counted before any string is built from it,
	// so a long name repeated over many references costs no memory.
	if len(name) > maxNameLen {
		gathered.drop()
		return
	}
	// Yarn wraps a package's locator in one `virtual:<hash>#` prefix, with no `#` in the hash
	// (virtualizePackage in structUtils.ts), and VirtualFetcher throws for one with no `#`
	// (VirtualFetcher.ts, both at @yarnpkg/cli/4.9.2), so a
	// prefix with no `#`, or a second prefix inside the first, is dropped and counted. The
	// reference inside the prefix, or one with none, needs a protocol, which Yarn always writes
	// (yarnRangeProtocol), and one without is dropped and counted rather than skipped unseen.
	if after, virtual := strings.CutPrefix(reference, "virtual:"); virtual {
		_, inner, hashed := strings.Cut(after, "#")
		if !hashed || strings.HasPrefix(inner, "virtual:") {
			gathered.drop()
			return
		}
		reference = inner
	}
	if !yarnRangeProtocol(reference) {
		gathered.drop()
		return
	}
	if seen[yarnLocator{name, reference}] {
		return
	}
	seen[yarnLocator{name, reference}] = true
	found := candidate{name: name}
	switch protocol, _, _ := strings.Cut(reference, ":"); protocol {
	case "workspace":
		return
	case "npm":
		found.version, found.kind = npmReferenceVersion(reference), kindRemote
		if strings.Contains(reference, "::") {
			found.identity = locationIdentity(reference)
			found.resolved, found.locationUnread = yarnArchiveURL(reference)
		}
		if found.version == "" {
			gathered.drop()
			return
		}
	case "patch":
		found.version = patchedVersion(reference)
		if found.version == "" {
			return
		}
		// A source yarnGitCommit cannot decide git or remote is dropped and counted, as the
		// yarn.lock parser does.
		if undecided := yarnPatchSource(&found, reference, yarnAnyPatchReadings); undecided {
			gathered.drop()
			return
		}
	default:
		return
	}
	found.patchUnknown = found.patchUnknown || patchCut
	if found.version == "" {
		return
	}
	if direct != nil {
		found.relationship = relationshipIndirect
		if declaredBy := direct[name+"\x00"+reference]; declaredBy != "" {
			found.relationship = declaredBy
		}
	}
	gathered.add(found)
}

// stripVirtual removes the `virtual:<hash>#` prefix of a virtual package's reference.
func stripVirtual(reference string) string {
	if after, found := strings.CutPrefix(reference, "virtual:"); found {
		if _, rest, hashed := strings.Cut(after, "#"); hashed {
			return rest
		}
	}
	return reference
}

// npmReferenceVersion returns the version of an `npm:` reference, which is empty for any other
// protocol. Yarn appends `::__archiveUrl=...` when a package's tarball is not at the registry's
// usual path. The version is the part before it, and yarnArchiveURL reads the URL.
func npmReferenceVersion(reference string) string {
	version, found := strings.CutPrefix(reference, "npm:")
	if !found {
		return ""
	}
	version, _, _ = strings.Cut(version, "::")
	return version
}

// patchedVersion returns the version a `patch:` reference applies its patch to, such as `5.3.3`
// in `patch:typescript@npm%3A5.3.3#optional!builtin<compat/typescript>::version=5.3.3&hash=...`:
// an `npm:` locator's version, whatever its name, since Yarn's PatchResolver gives the patch
// locator the dependency's name, an alias's included, and resolves the source under its own
// (resolve in PatchResolver.ts at 4.9.2), and for any other locator, such as `file:` or
// `portal:`, the `version` parameter, which Yarn's patch plugin sets to the patched package's own
// version (makeLocator in patchUtils.ts), when it is one semantic version. Otherwise it is empty.
func patchedVersion(reference string) string {
	// RANGE_REGEX needs a `#` before any `::`, and its `.` stops at a line terminator, so
	// parseSpec refuses a locator otherwise, as yarnPatchSource reads it.
	rest := strings.TrimPrefix(reference, "patch:")
	hash, params := strings.IndexByte(rest, '#'), strings.Index(rest, "::")
	if hash < 0 || params >= 0 && params < hash ||
		strings.ContainsAny(rest[hash+1:], "\n\r\u2028\u2029") {
		return ""
	}
	inner, selector := rest[:hash], rest[hash+1:]
	// parseRange decodes the whole source with decodeURIComponent before parseLocator splits it,
	// so an encoded `@` separates the name too, as yarnPatchSource reads it.
	source, err := url.PathUnescape(inner)
	if err != nil || !utf8.ValidString(source) {
		return ""
	}
	// A source with no reference is read as `unknown`, which parseLocator refuses.
	decoded, ok := yarnLocatorReference(source)
	if !ok || decoded == "" {
		return ""
	}
	if strings.HasPrefix(decoded, "npm:") {
		return npmReferenceVersion(decoded)
	}
	// Yarn writes the parameters with querystring.stringify after `::` (makeRange in structUtils.ts).
	_, encodedParams, _ := strings.Cut(selector, "::")
	// patchUtils reads the binding only when querystring gives one string, so a repeated one,
	// which it gives as an array, is no version (parseLocator in patchUtils.ts at 4.9.2).
	// querystring.parse reads the fields before its 1,000th `&`, empty ones included, so a field
	// after them is not seen, and decodes each key and value leniently.
	version, versions, fields := "", 0, 0
	for field := range strings.SplitSeq(encodedParams, "&") {
		if fields++; fields > yarnMaxBindingFields {
			break
		}
		rawKey, rawValue, _ := strings.Cut(field, "=")
		if querystringUnescape(rawKey) == "version" {
			version, versions = querystringUnescape(rawValue), versions+1
		}
	}
	if versions == 1 && versionRe.MatchString(version) {
		return version
	}
	return ""
}

// The Plug'n'Play state is a JSON object whose `packageRegistryData` is an array of
// `[name, [[reference, information], ...]]`, with a name and reference of null for the project's
// top-level entry. A package's information is an object whose `packageDependencies` lists what it
// depends on, as `[name, reference]`, where the reference is a string, `[real name, reference]`
// for an alias, or null for a peer dependency nothing provides. The elements differ in type, so
// each is read from the raw state on its own.

// errPnpLayout reports a Plug'n'Play state whose values are not the types Yarn writes.
var errPnpLayout = errors.New("js_packages: not Yarn's Plug'n'Play state")

// errPnpRepeatedDependency reports a workspace that declares one dependency name twice, which
// Yarn's writer never writes and its loader reads as the last declaration.
var errPnpRepeatedDependency = errors.New("js_packages: a Plug'n'Play dependency declared twice")

// errPnpLongTuple reports a dependency pair or an alias with more than two elements, which Yarn's
// writer never writes and its loader reads by their first two.
var errPnpLongTuple = errors.New("js_packages: a Plug'n'Play pair with more than two elements")

// errPnpUnwritten reports a dependency list in another form that Yarn's loader reads without
// throwing and its writer never writes, such as an entry with a null name or a reference that is
// a number.
var errPnpUnwritten = errors.New("js_packages: a Plug'n'Play dependency in a form Yarn does not write")

// parsePnpData reads .pnp.data.json, the Plug'n'Play state Yarn Berry writes beside .pnp.cjs when
// inlining is turned off. Yarn 4's split loader passes the file's text to JSON.parse, which refuses
// a leading byte order mark, and Yarn 2 and 3's loads it with require, which removes one
// (generateSplitSetup in generatePnpScript.ts at @yarnpkg/cli/4.9.2 and 3.8.7, and
// Module._extensions['.json'] in Node's lib/internal/modules/cjs/loader.js), and Yarn writes none,
// so a file with one is not modeled, unless its state is malformed, which both refuse.
func parsePnpData(data []byte) parseResult {
	stripped := devclients.StripBOM(data)
	result := parsePnpState(stripped)
	if len(stripped) != len(data) && !result.Malformed {
		return parseResult{FormUnmodeled: true}
	}
	return result
}

// The markers of the state in .pnp.cjs: Yarn 4 embeds it as a JavaScript string literal, Yarn 3.2
// to 3.6 as a string literal passed to JSON.parse, and Yarn 2 to 3.1 as an object literal.
const (
	pnpStringMarker = "const RAW_RUNTIME_STATE ="
	pnpObjectMarker = "return hydrateRuntimeState("
	pnpParseMarker  = "JSON.parse('"
)

// pnpSplitLoaders are what Yarn's split setup passes to hydrateRuntimeState instead of an
// embedded state, by generatePnpScript.ts in yarnpkg/berry: the data file read and parsed by
// Yarn 4, and the data file required by Yarn 2 and 3.
var pnpSplitLoaders = [][]byte{
	[]byte(pnpObjectMarker + "JSON.parse(fs.readFileSync(pnpDataFilepath"),
	[]byte(pnpObjectMarker + "require(dataLocation)"),
}

// parsePnpScript reads the Plug'n'Play state that .pnp.cjs embeds. The script is never run. Yarn 4
// writes `const RAW_RUNTIME_STATE =` at the start of a line and, on the next line, the state as a
// single-quoted string literal, which pnpStringLiteral decodes into a copy. Only that declaration
// is taken for Yarn 4's (yarnStateDeclaration), because a Yarn 2 or 3 state can contain the same
// text in a string, which never starts a line. Yarn 2 and 3's marker comes before their state, so
// its first occurrence is the one the setup writes. Yarn 3.2 to 3.6 pass the same kind of
// literal to JSON.parse after `return hydrateRuntimeState(`, and Yarn 2 to 3.1 write an object
// literal there, which is JSON apart from the trailing commas Yarn 3.0 and 3.1 write. Those are
// removed into a copy (devclients.StripJSONC) before the state is decoded. Each form makes one
// copy, at most the file, which maxLockfileSize bounds, and it is the one allocation in proportion
// to the file's size. A script that has neither marker and passes the data file to
// hydrateRuntimeState as Yarn's split setup writes it,
// `hydrateRuntimeState(JSON.parse(fs.readFileSync(pnpDataFilepath` in Yarn 4 and
// `hydrateRuntimeState(require(dataLocation)` in Yarn 2 and 3, at the start of a line
// (lineStartOffset), is a split loader, which loads its state from .pnp.data.json, so it lists
// nothing, is not a finding, and reports PnpSplitLoader. A mention of .pnp.data.json alone does
// not make one. Any other script is malformed.
func parsePnpScript(data []byte) parseResult {
	if start := yarnStateDeclaration(data); start >= 0 {
		state, ok := pnpStringLiteral(data[start+len(pnpStringMarker):])
		if !ok {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(start))}
		}
		return withoutErrorLine(parsePnpState(state))
	}
	for rest, offset := data, 0; ; {
		at := bytes.Index(rest, []byte(pnpObjectMarker))
		if at < 0 {
			break
		}
		offset += at + len(pnpObjectMarker)
		rest = data[offset:]
		object := bytes.TrimLeft(rest, " \t\r\n")
		// Yarn 3.2 to 3.6 pass the state to JSON.parse as a string literal, escaped as Yarn 4
		// escapes RAW_RUNTIME_STATE (generateStringLiteral in yarnpkg/berry).
		if literal, found := bytes.CutPrefix(object, []byte(pnpParseMarker)); found {
			state, ok := pnpLiteralBody(literal, ')')
			if !ok {
				return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
			}
			return withoutErrorLine(parsePnpState(state))
		}
		if len(object) == 0 || object[0] != '{' {
			continue
		}
		end, ok := jsonValueEnd(object)
		if !ok {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
		}
		// JavaScript reads a comma with no value before it in an array as a hole, and Yarn writes
		// none, so such an object is not modeled, as is a comment jsoncForms finds read otherwise.
		if breakDiffers, emptyElement := jsoncForms(object[:end]); breakDiffers || emptyElement {
			return parseResult{FormUnmodeled: true}
		}
		state, terminated := devclients.StripJSONC(object[:end])
		if !terminated {
			return parseResult{Malformed: true, ErrorLine: lineAt(data, int64(offset))}
		}
		result := parsePnpState(state)
		// devclients.StripJSONC keeps every line break, comments' included, so a line of the copy
		// is a line of the script, and the count of line breaks confirms it.
		if result.ErrorLine > 0 && bytes.Count(state, []byte("\n")) == bytes.Count(object[:end], []byte("\n")) {
			result.ErrorLine += lineAt(data, int64(len(data)-len(object))) - 1
		} else {
			result.ErrorLine = 0
		}
		return result
	}
	for _, loader := range pnpSplitLoaders {
		if lineStartOffset(data, loader) >= 0 {
			return parseResult{PnpSplitLoader: true}
		}
	}
	return parseResult{Malformed: true}
}

// lineStartOffset returns the offset of the first occurrence of marker that starts a line, after
// optional spaces or tabs, or -1. generateLoader in yarnpkg/berry indents the setup it writes, the
// split loader's call included, by two spaces at the start of each line, so the call in a comment
// or a string after other text on its line is not taken for it. Only the spaces and tabs before
// each occurrence are scanned, so many occurrences on one line cost no more than the line.
func lineStartOffset(data, marker []byte) int {
	for offset := 0; ; {
		at := bytes.Index(data[offset:], marker)
		if at < 0 {
			return -1
		}
		start := offset + at
		offset = start + len(marker)
		if before := bytes.TrimRight(data[:start], " \t"); len(before) == 0 || before[len(before)-1] == '\n' {
			return start
		}
	}
}

// withoutErrorLine leaves out the line of a state decoded from a string literal, whose lines are
// not the script's.
func withoutErrorLine(result parseResult) parseResult {
	result.ErrorLine = 0
	return result
}

// yarnStateDeclaration returns the offset of Yarn 4's `const RAW_RUNTIME_STATE =` declaration, or
// -1: an occurrence at the start of a line, after optional spaces or tabs, and followed by a line
// break and a single quote, as generatePnpScript.ts in yarnpkg/berry writes it.
func yarnStateDeclaration(data []byte) int {
	for offset := 0; ; {
		at := bytes.Index(data[offset:], []byte(pnpStringMarker))
		if at < 0 {
			return -1
		}
		start := offset + at
		offset = start + len(pnpStringMarker)
		// Only the spaces and tabs before it are scanned, so many occurrences on one line cost
		// no more than the line.
		before := bytes.TrimRight(data[:start], " \t")
		after := data[offset:]
		if (len(before) == 0 || before[len(before)-1] == '\n') &&
			(bytes.HasPrefix(after, []byte("\n'")) || bytes.HasPrefix(after, []byte("\r\n'"))) {
			return start
		}
	}
}

// pnpStringLiteral decodes the string literal that follows `const RAW_RUNTIME_STATE =`: a line
// break, a single quote, the text, and a closing quote followed by a semicolon. Yarn escapes three
// things in it: a backslash as `\\`, a single quote as `\'`, and each line break as a backslash
// before it, which the literal continues past. Any other escape, a line break with no backslash
// before it, and a literal that does not close are refused, so the decoding is one linear pass
// that never guesses at JavaScript it does not expect.
func pnpStringLiteral(rest []byte) ([]byte, bool) {
	rest = bytes.TrimPrefix(rest, []byte("\r"))
	rest, found := bytes.CutPrefix(rest, []byte("\n'"))
	if !found {
		if rest, found = bytes.CutPrefix(rest, []byte("\r\n'")); !found {
			return nil, false
		}
	}
	return pnpLiteralBody(rest, ';')
}

// pnpLiteralBody decodes a single-quoted string literal as Yarn writes it, starting after the
// opening quote: only a backslash, a quote and a backslash-continued line break are escaped. It
// reports whether the closing quote is followed by next.
func pnpLiteralBody(rest []byte, next byte) ([]byte, bool) {
	decoded := make([]byte, 0, len(rest))
	for index := 0; index < len(rest); index++ {
		switch char := rest[index]; char {
		case '\'':
			return decoded, index+1 < len(rest) && rest[index+1] == next
		case '\n', '\r':
			return nil, false
		case '\\':
			index++
			if index >= len(rest) {
				return nil, false
			}
			switch rest[index] {
			case '\n':
			case '\r':
				if index+1 < len(rest) && rest[index+1] == '\n' {
					index++
				}
			case '\'', '\\':
				decoded = append(decoded, rest[index])
			default:
				return nil, false
			}
		default:
			decoded = append(decoded, char)
		}
	}
	return nil, false
}

// jsonValueEnd returns the length of the JSON object at the start of data, by counting brackets
// outside strings and comments, or false when it does not close. It finds where the object ends
// without reading the JavaScript after it, and parsePnpState then bounds its nesting. Yarn writes
// no comment in the object, but devclients.StripJSONC removes one, so a bracket in a `//` or
// `/* */` comment does not end the object either. A `//` comment ends at a line feed, a carriage
// return, U+2028 or U+2029, as JavaScript ends it, so the object ends where JavaScript's does, and
// jsoncForms then finds a comment that StripJSONC reads otherwise.
func jsonValueEnd(data []byte) (int, bool) {
	depth, inString, escaped := 0, false, false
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
		case char == '/' && index+1 < len(data) && data[index+1] == '/':
			end := index + 2
			for end < len(data) && data[end] != '\n' && data[end] != '\r' && !lineBreakNotFeed(data, end) {
				end++
			}
			if end == len(data) {
				return 0, false
			}
			index = end
		case char == '/' && index+1 < len(data) && data[index+1] == '*':
			end := bytes.Index(data[index+2:], []byte("*/"))
			if end < 0 {
				return 0, false
			}
			index += end + 3
		case char == '"':
			inString = true
		case char == '{' || char == '[':
			depth++
		case char == '}' || char == ']':
			depth--
			if depth == 0 {
				return index + 1, true
			}
		}
	}
	return 0, false
}

// parsePnpState lists the packages of a Plug'n'Play state. Each workspace is in
// `packageRegistryData` with a `workspace:` reference, `workspace:.` for the root, and the
// top-level entry with a null name repeats the root's dependencies. A package a workspace's
// `packageDependencies` names by its exact reference is direct_root when the root names it and
// direct_workspace when only another workspace does, and any other package is indirect. A form
// hydrateRuntimeState throws for (hydrateRuntimeState.ts at @yarnpkg/cli/4.9.2), such as null
// information, makes the state malformed, and a form it loads that Yarn's generateSerializedState
// does not write, such as information that is not an object or a name that is not a string, makes
// it not modeled, as does a packageLocation pnpLocationWritten refuses, though Yarn 2.4.3 throws
// for one that is not a string, and pnpRuntimeFields checks the fields beside packageRegistryData
// that hydrateRuntimeState reads by the same rules. The state records no format version, integrity,
// dependency type or install-script mark. The state is checked as
// JSON first, and each name group and each reference is then read on its own, at most
// maxRecordsPerFile of them together, and at most maxRecordsPerFile declared dependencies, so the
// memory a parse takes is bounded.
func parsePnpState(data []byte) parseResult {
	if result, refused := refusedJSON(data); refused {
		return result
	}
	// Yarn reads the state with JSON.parse, which keeps an unpaired UTF-16 surrogate escape as a
	// lone surrogate, and builds its names, references and each package's dependencies into maps
	// keyed by those strings (hydrateRuntimeState.ts at @yarnpkg/cli/4.9.2). Go's decoder reads
	// such an escape as U+FFFD, so `"\ud800"` and `"\ufffd"` would be one name or reference to the
	// table and two to Yarn, and a state with one anywhere is not modeled.
	if !surrogatesPaired(data) {
		return parseResult{FormUnmodeled: true}
	}
	registry := jsonMember(data, "packageRegistryData")
	if jsonNull(registry) {
		return parseResult{Malformed: true}
	}
	type located struct{ name, reference string }
	var listed []located
	var budget recordBudget
	direct := make(map[string]string)
	ok := true
	// hydrateRuntimeState builds packageRegistryData into a Map of name groups, each a Map of
	// references (hydrateRuntimeState.ts at @yarnpkg/cli/4.9.2), so a later repeat of a name or of
	// a reference in its group replaces the earlier one in the registry, while
	// packageLocatorsByLocations still keeps the earlier locator. Yarn writes neither, so a state with one is not modeled.
	// groups holds the hash of each name read and nullGroup whether the null name was, and
	// groupReferences each reference of the group being read, cleared for the next. A hash keeps
	// the set within the parse's memory bound, and two names that share one, which only reads the
	// state as not modeled, are not a concern.
	seed := maphash.MakeSeed()
	groups, groupReferences := make(map[uint64]struct{}), make(map[string]struct{})
	// unwritten is set by a form hydrateRuntimeState loads that Yarn's writer does not write, such
	// as a pair with more elements than Yarn writes, which Yarn reads by its first two. Each form
	// that throws is checked before one that only sets unwritten, in each group and pair, so such
	// a group or pair is malformed. The read stops at the first form that does either, so a later
	// form that throws can leave a state Yarn cannot load not modeled rather than malformed.
	nullGroup, repeated, unwritten := false, false, false
	isArray := jsonElements(registry, func(element []byte) bool {
		// Each name group is a record, charged before it is read, so a state of many groups with
		// empty or null references is bounded as one of many references is.
		if !budget.record() {
			return false
		}
		rawName, references, isPair, longer := jsonPair(element)
		if longer {
			unwritten = true
			return false
		}
		// hydrateRuntimeState destructures each group into a name and its references and maps the
		// references, so a group that is not an array of two, or whose references are not an
		// array, null included, throws. A group that is a string destructures into characters,
		// and a string has no map either.
		if !isPair || references[0] != '[' {
			ok = false
			return false
		}
		// The name is a Map key of any type, so a name that is neither a string nor null loads,
		// and Yarn writes none. Its group's pairs are still checked for a form that throws.
		nameNull := jsonNull(rawName)
		var name string
		nameRead := nameNull || json.Unmarshal(rawName, &name) == nil
		switch {
		case !nameRead:
		case nameNull:
			repeated, nullGroup = nullGroup, true
		default:
			hash := maphash.String(seed, name)
			_, repeated = groups[hash]
			groups[hash] = struct{}{}
		}
		if repeated {
			return false
		}
		clear(groupReferences)
		jsonElements(references, func(pair []byte) bool {
			if !budget.record() {
				return false
			}
			rawReference, information, isPair, longer := jsonPair(pair)
			if longer {
				unwritten = true
				return false
			}
			if !isPair {
				// A pair that is a string destructures into its first two characters, a reference
				// and information that are both strings, which loads unless the group's name is
				// null. Any other value, and a pair of fewer than two elements, whose information
				// is undefined, throws.
				var text string
				if !nameNull && pair[0] == '"' && json.Unmarshal(pair, &text) == nil &&
					utf8.RuneCountInString(text) >= 2 {
					unwritten = true
					return false
				}
				ok = false
				return false
			}
			// hydrateRuntimeState throws for a name and reference of which only one is null, which
			// Yarn writes only for the top-level record, both null, and for null information, whose
			// fields it reads.
			referenceNull := jsonNull(rawReference)
			if nameNull != referenceNull || jsonNull(information) {
				ok = false
				return false
			}
			// Information that is not an object reads every field as undefined, which loads.
			if !jsonObject(information) {
				unwritten = true
				return false
			}
			var reference string
			referenceRead := referenceNull || json.Unmarshal(rawReference, &reference) == nil
			relationship := ""
			switch {
			case !nameRead || !referenceRead:
			case nameNull:
				relationship = relationshipDirectRoot
			case stripVirtual(reference) == "workspace:.":
				relationship = relationshipDirectRoot
			case strings.HasPrefix(stripVirtual(reference), "workspace:"):
				relationship = relationshipDirectWorkspace
			}
			// hydrateRuntimeState builds every package's packageDependencies into a Map, so each
			// package's list is checked, and only a workspace's declares anything.
			declarations := &budget
			if relationship == "" {
				declarations = nil
			}
			fields := pnpInformationFields(information)
			err := pnpDeclarations(fields.peers, fields.dependencies, relationship, direct, declarations)
			if err != nil {
				repeated = errors.Is(err, errPnpRepeatedDependency)
				unwritten = errors.Is(err, errPnpLongTuple) || errors.Is(err, errPnpUnwritten)
				ok = false
				return false
			}
			if !pnpLocationWritten(fields.location) {
				unwritten = true
				return false
			}
			// A reference is a Map key of any type too.
			if !nameRead || !referenceRead {
				unwritten = true
				return false
			}
			if _, found := groupReferences[reference]; found {
				repeated = true
				return false
			}
			groupReferences[reference] = struct{}{}
			if !nameNull {
				listed = append(listed, located{name, reference})
			}
			return true
		})
		unwritten = unwritten || ok && !nameRead
		return ok && !repeated && !unwritten && !budget.recordsSpent
	})
	// A form the registry throws for is one the read stopped at with nothing else to report, and
	// the runtime fields are checked in full, so a throw in either is malformed, whatever form
	// before it only loads.
	runtimeThrows, runtimeUnwritten := pnpRuntimeFields(data)
	if runtimeThrows || (!isArray || !ok) && !repeated && !unwritten {
		return parseResult{Malformed: true}
	}
	if repeated || unwritten || runtimeUnwritten {
		return parseResult{FormUnmodeled: true}
	}
	// With no declarations the state says nothing about relationship, as yarn.lock without a
	// workspace entry does not.
	if len(direct) == 0 {
		direct = nil
	}
	gathered := newCollector("")
	seen := make(map[yarnLocator]bool, len(listed))
	// hydrateRuntimeState keeps the last group of a name, so when the record cap stopped the read,
	// a later group can drop a locator kept here for a patched or unpatched one, and every
	// listed locator's patched is NULL.
	for _, entry := range listed {
		addYarnLocator(gathered, seen, entry.name, entry.reference, direct, budget.recordsSpent)
	}
	budget.mark(&gathered.result)
	return gathered.finish()
}

// pnpRuntimeFields checks the fields of a Plug'n'Play state other than packageRegistryData that
// hydrateRuntimeState reads as it loads the state (hydrateRuntimeState.ts at @yarnpkg/cli/4.9.2 and
// 3.8.7), none of which names a package. throws reports a form it throws for, and unwritten a form
// it loads that generateSerializedState never writes. Yarn's writer emits `ignorePatternData` as a
// string or null, `fallbackExclusionList` as an array of `[name, [reference, ...]]` and
// `fallbackPool` as an array of `[name, reference]`, a reference a string, `[name, reference]` or
// null (generateSerializedState.ts at both tags). hydrateRuntimeState passes a non-null
// `ignorePatternData` to `new RegExp`, which throws for a pattern JavaScript refuses, and the
// table does not check a pattern, so a string is trusted, and any other value, an absent one
// included, which `new RegExp` reads through its text, is unwritten. It calls `map` on
// `fallbackExclusionList`, which throws for any value but an array, destructures each item, which
// throws for any item but an array or a string, and builds an item's second element into a Set,
// which throws for any value but an array, a string, null or an absent one. It builds
// `fallbackPool` into a Map, which takes null, an absent value and an empty string as no entries,
// throws for a number, a boolean, an object and a non-empty string, whose characters are not
// entries, and throws for an item of an array that is neither an array nor an object. Every item
// of both lists is checked, so a throw after an unwritten item still throws. Strings are told by
// their first byte, as the state is valid JSON, so the check is one pass that allocates nothing
// per item. Yarn 2.4.3 also writes `locationBlacklistData` as an array of strings, which its
// hydrateRuntimeState iterates and Yarn 3 and 4's do not read (generateSerializedState.ts and
// hydrateRuntimeState.ts at @yarnpkg/cli/2.4.3), so a state without it, as Yarn 3 and 4 write it,
// is read, and one with it in another form, which Yarn 2.4.3 throws for when it cannot be
// iterated and Yarn 3 and 4 load, is unwritten.
func pnpRuntimeFields(state []byte) (throws, unwritten bool) {
	var ignore, exclusions, pool, excludedLocations []byte
	jsonMembers(state, func(key string, value []byte) bool {
		switch key {
		case "ignorePatternData":
			ignore = value
		case "fallbackExclusionList":
			exclusions = value
		case "fallbackPool":
			pool = value
		case "locationBlacklistData":
			excludedLocations = value
		}
		return true
	})
	if ignore == nil || !bytes.Equal(ignore, []byte("null")) && ignore[0] != '"' {
		unwritten = true
	}
	if excludedLocations != nil && (excludedLocations[0] != '[' || !jsonStrings(excludedLocations)) {
		unwritten = true
	}
	if exclusions == nil || exclusions[0] != '[' {
		return true, unwritten
	}
	jsonElements(exclusions, func(item []byte) bool {
		switch item[0] {
		case '[':
		case '"':
			unwritten = true
			return true
		default:
			throws = true
			return false
		}
		name, references, isPair, _ := jsonPair(item)
		if !jsonNull(references) && references[0] != '[' && references[0] != '"' {
			throws = true
			return false
		}
		if !isPair || name[0] != '"' || references[0] != '[' || !jsonStrings(references) {
			unwritten = true
		}
		return true
	})
	if throws {
		return true, unwritten
	}
	switch {
	case jsonNull(pool) || string(pool) == `""`:
		unwritten = true
	case pool[0] != '[':
		throws = true
	default:
		jsonElements(pool, func(item []byte) bool {
			if item[0] != '[' && item[0] != '{' {
				throws = true
				return false
			}
			name, reference, isPair, _ := jsonPair(item)
			if !isPair || name[0] != '"' || !pnpFallbackReference(reference) {
				unwritten = true
			}
			return true
		})
	}
	return throws, unwritten
}

// pnpFallbackReference reports whether a raw `fallbackPool` reference is one Yarn's writer emits:
// a string, null, or an alias of two strings.
func pnpFallbackReference(reference []byte) bool {
	if reference[0] == '"' || jsonNull(reference) {
		return true
	}
	name, aliased, isPair, _ := jsonPair(reference)
	return isPair && name[0] == '"' && aliased[0] == '"'
}

// jsonStrings reports whether every element of a raw JSON array is a string, told by its first
// byte, since the array is valid JSON.
func jsonStrings(array []byte) bool {
	allStrings := true
	jsonElements(array, func(element []byte) bool {
		allStrings = element[0] == '"'
		return allStrings
	})
	return allStrings
}

// jsonPair returns the two elements of a raw JSON array, and reports false when the value is not
// an array or does not have exactly two elements. A missing element is not a null, which Yarn
// writes as the name and reference of the top-level entry, so a one-element pair is refused.
// Yarn's generateSerializedState.ts writes every pair with two elements, and hydrateRuntimeState
// reads each pair by its first two, with a destructuring or a Map, so longer reports an array with
// a third element, which leaves the state not modeled, and nothing after the third is read.
func jsonPair(array []byte) (first, second []byte, ok, longer bool) {
	count := 0
	isArray := jsonElements(array, func(element []byte) bool {
		switch count {
		case 0:
			first = element
		case 1:
			second = element
		}
		count++
		return count <= 2
	})
	return first, second, isArray && count == 2, isArray && count > 2
}

// jsonObject reports whether a decoded JSON value is an object. A missing element is nil.
func jsonObject(value json.RawMessage) bool {
	return bytes.HasPrefix(bytes.TrimSpace(value), []byte("{"))
}

// pnpDeclarations records in direct, under relationship, the real name and the reference without
// its virtual prefix of each package a workspace's information depends on, from the raw
// `packagePeers` and `packageDependencies` values pnpInformationFields finds, the key
// addYarnLocator looks up. Every declaration is counted as a declared name before it is read, a
// null one included, so the work is bounded as the keys kept are, and once the names are spent
// the rest of the workspace's declarations are not read and the result is truncated. A patched copy
// or an archive URL is a reference of its own, so it is not mistaken for the plain `npm:`
// reference at the same version. With no relationship and no budget the list is only checked,
// which costs no memory. hydrateRuntimeState builds the list into a Map keyed by the declared
// name, the alias's own name for an alias (hydrateRuntimeState.ts at @yarnpkg/cli/4.9.2), so a
// later declaration of a name, a null one included, replaces an earlier one, and
// generateSerializedState writes each name once, from that Map. A workspace that declares a name
// twice returns errPnpRepeatedDependency, which leaves the state not modeled. Each name read is
// kept as a hash, so the set costs no copy of a long name, and two names that share one only
// leave the state not modeled.
func pnpDeclarations(peers, dependencies []byte, relationship string, direct map[string]string,
	budget *recordBudget) error {
	// hydrateRuntimeState builds packagePeers into a Set, which takes an absent or null value, an
	// array or a string and throws for any other value, and the table reads nothing else of it.
	if !jsonNull(peers) && peers[0] != '[' && peers[0] != '"' {
		return errPnpLayout
	}
	if jsonNull(dependencies) {
		return nil
	}
	// A Map takes an empty string as no entries, and Yarn writes an array.
	if string(dependencies) == `""` {
		return errPnpUnwritten
	}
	var err error
	var seed maphash.Seed
	var declaredNames map[uint64]struct{}
	if relationship != "" {
		seed, declaredNames = maphash.MakeSeed(), make(map[uint64]struct{})
	}
	isArray := jsonElements(dependencies, func(dependency []byte) bool {
		if budget != nil && !budget.name() {
			return false
		}
		// A Map takes an entry that is an array or an object, reading its 0 and 1 properties, so
		// an entry of fewer than two elements, or an object, loads, and an entry of any other
		// type, null included, throws.
		if dependency[0] != '[' && dependency[0] != '{' {
			err = errPnpLayout
			return false
		}
		rawName, rawReference, isPair, longer := jsonPair(dependency)
		var name, reference string
		if longer {
			err = errPnpLongTuple
			return false
		}
		// null decodes into a string without an error, so a name and an alias's elements are
		// told apart as null by their bytes. A name of another type is a Map key that loads.
		if !isPair || jsonNull(rawName) || json.Unmarshal(rawName, &name) != nil {
			err = errPnpUnwritten
			return false
		}
		if declaredNames != nil {
			hash := maphash.String(seed, name)
			if _, found := declaredNames[hash]; found {
				err = errPnpRepeatedDependency
				return false
			}
			declaredNames[hash] = struct{}{}
		}
		switch {
		case bytes.Equal(rawReference, []byte("null")):
			return true
		case json.Unmarshal(rawReference, &reference) == nil:
		case rawReference[0] == '[':
			// An alias is a pair of strings, read one element at a time, and Yarn reads an alias
			// by its first two elements, so a longer array leaves the state not modeled at its
			// third element, and nothing after it is decoded.
			var aliased [2]string
			count := 0
			jsonElements(rawReference, func(element []byte) bool {
				if count == len(aliased) {
					count = len(aliased) + 1
					return false
				}
				if jsonNull(element) || json.Unmarshal(element, &aliased[count]) != nil {
					count = -1
					return false
				}
				count++
				return true
			})
			if count > len(aliased) {
				err = errPnpLongTuple
				return false
			}
			// Yarn's loader keeps any reference as it is, so an alias of other elements, or a
			// reference of another type, loads.
			if count != len(aliased) {
				err = errPnpUnwritten
				return false
			}
			name, reference = aliased[0], aliased[1]
		default:
			err = errPnpUnwritten
			return false
		}
		if relationship == "" {
			return true
		}
		key := name + "\x00" + stripVirtual(reference)
		current := direct[key]
		if reference == "" {
			return true
		}
		if relationshipRank[relationship] > relationshipRank[current] {
			direct[key] = relationship
		}
		return true
	})
	if err == nil && !isArray {
		err = errPnpLayout
	}
	return err
}

// pnpFields are the raw values of the members of a Plug'n'Play package's information that the
// table checks, each nil when the member is absent.
type pnpFields struct{ peers, dependencies, location []byte }

// pnpInformationFields finds a package's `packagePeers`, `packageDependencies` and
// `packageLocation` in one pass over its information, the last member of each name, as
// JSON.parse keeps the last of a repeated key, so each member's key is decoded once.
func pnpInformationFields(information []byte) pnpFields {
	var fields pnpFields
	jsonMembers(information, func(key string, value []byte) bool {
		switch key {
		case "packagePeers":
			fields.peers = value
		case "packageDependencies":
			fields.dependencies = value
		case "packageLocation":
			fields.location = value
		}
		return true
	})
	return fields
}

// pnpLocationWritten reports whether a raw `packageLocation` is in the form Yarn's writer emits:
// a string that starts with `./` or `../` and ends with `/`. PnpLinker's normalizeDirectoryPath
// writes every location as the path from the project, with `./` before one that starts neither
// with `./` nor `../`, and a `/` at the end (PnpLinker.ts at @yarnpkg/cli/2.4.3, 3.8.7 and
// 4.9.2), and JSON.stringify escapes neither a dot nor a slash, so the raw value is checked. Yarn
// 2.4.3's hydrateRuntimeState joins each location to the project's path as it loads the state,
// which throws for one that is not a string, while Yarn 3 and 4's join it only when a script
// requires the package, and the state does not record which Yarn wrote it, so a location that is
// absent or in another form leaves the state not modeled rather than malformed.
func pnpLocationWritten(location []byte) bool {
	return len(location) >= len(`"./"`) &&
		(bytes.HasPrefix(location, []byte(`"./`)) || bytes.HasPrefix(location, []byte(`"../`))) &&
		bytes.HasSuffix(location, []byte(`/"`))
}

// yamlScalarItem reports whether a list item is a string to js-yaml's default schema, which pnpm
// reads .modules.yaml with: a yamlStringItem that is not a plain null, `~`, `null`, `Null` or
// `NULL`, or a plain boolean, number or timestamp, so the YAML form refuses what the JSON form
// refuses, an item that is not a string or is null.
func yamlScalarItem(item string) bool {
	item = strings.TrimLeft(item, " \t")
	return yamlStringItem(item) && !yamlNulls[item] &&
		(!yamlNonStringRe.MatchString(item) || strings.HasSuffix(item, "_"))
}

// yamlNonStringRe matches the plain scalars js-yaml's default schema reads as a boolean, an
// integer, a float or a timestamp (bool.js, int.js, float.js and timestamp.js in js-yaml 4),
// except that js-yaml reads a scalar ending in `_` as a string: resolveYamlInteger returns
// `hasDigits && ch !== '_'` and resolveYamlFloat refuses a last `_` (int.js and float.js at 4.1.0),
// so `1_`, `0x_`, `1.0_` and `._` are strings, which yamlScalarItem checks.
var yamlNonStringRe = regexp.MustCompile(`^(?:true|True|TRUE|false|False|FALSE|` +
	`[-+]?(?:0b[01_]+|0o[0-7_]+|0x[0-9a-fA-F_]+|[0-9][0-9_]*)|` +
	`[-+]?[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9_]+(?:[eE][-+]?[0-9]+)?|` +
	`[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)|` +
	`[0-9]{4}-[0-9]{2}-[0-9]{2}|` +
	`[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?` +
	`(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$`)

// yamlFlowValue returns the node a YAML line holds where a flow collection can start, trimmed:
// after an explicit value's `:` and any sequence dashes, the item itself when it starts with `[`
// or `{`, which is a flow collection whether or not a `: ` follows it, so a `: ` inside it is not
// taken for its key's, and otherwise the value after the item's key, or the item when it has no
// key.
func yamlFlowValue(trimmed string) string {
	field, compact := cutSeparator(trimmed)
	if !compact {
		field = trimmed
	}
	item, _ := yamlSequenceItem(field)
	if item != "" && (item[0] == '[' || item[0] == '{') {
		return strings.Trim(item, " \t")
	}
	if _, raw, separated := splitKeyRaw(item); separated {
		item = raw
	}
	return strings.Trim(item, " \t")
}

// yamlDashLine reports whether a line starts with a block sequence item's `-`, one before a space,
// a tab or the line's end (readBlockSequence at 4.1.0).
func yamlDashLine(line string) bool {
	return line == "-" || strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "-\t")
}

// yamlStringItem reports whether a list item is one scalar, which js-yaml's failsafe schema reads
// as a string: plain, or quoted with the quote closing at its end. A flow collection, `[a]` or
// `{a: b}`, a mapping, `a: b`, an empty item, which is null, and a plain item that starts with a
// character js-yaml's readPlainScalar refuses there, such as `&`, `*`, `!`, `|` or `>`, or with
// `-`, `?` or `:` and a space, are not.
func yamlStringItem(item string) bool {
	// js-yaml skips the spaces and tabs after the item's `-` (skipSeparationSpace).
	item = strings.TrimLeft(item, " \t")
	switch {
	case item == "":
		return false
	case item[0] == '\'' || item[0] == '"':
		return yarnValueQuoted(item)
	case strings.ContainsRune(",[]{}#&*!|>%@`", rune(item[0])):
		return false
	case strings.ContainsRune("-?:", rune(item[0])) && (len(item) == 1 || item[1] == ' ' ||
		item[1] == '\t'):
		return false
	}
	return !strings.Contains(item, ": ") && !strings.Contains(item, ":\t") && !strings.HasSuffix(item, ":")
}

// yarnStateLocationEscapes reports whether a `.yarn-state.yml` location, joined to the project path
// as findInstallState joins it with ppath.join, may name a path outside the project, which
// parseLocation refuses (NodeModulesLinker.ts at 4.9.2). ppath is POSIX, so the location is
// joined below a directory no location can name, one holding a NUL, and cleaned.
func yarnStateLocationEscapes(location string) bool {
	joined := path.Clean("/\x00/" + location)
	return joined != "/\x00" && !strings.HasPrefix(joined, "/\x00/")
}

// yamlNulls are the plain scalars js-yaml's default schema reads as null.
var yamlNulls = map[string]bool{"~": true, "null": true, "Null": true, "NULL": true}

// withoutRegistryHost removes the registry host pnpm 5 to 8 put at the start of the dependency
// path of a package from a registry other than the default, such as
// `registry.npmmirror.com/@esbuild/android-arm/0.17.12`. @pnpm/dependency-path takes a path that
// does not start with `/` as starting with a host. A pnpm 9 path, such as `fsevents@2.3.3` or
// `@scope/name@1.0.0`, also does not, so a first segment is taken for a host only when it has a
// `.` and neither `@` nor `:`.
func withoutRegistryHost(depPath string) string {
	host, rest, found := strings.Cut(depPath, "/")
	if !found || strings.ContainsAny(host, "@:") || !strings.Contains(host, ".") {
		return depPath
	}
	return rest
}

// parsePnpmModules reads the `skipped` list of node_modules/.modules.yaml, the optional packages
// pnpm did not install, such as another platform's binary. Each is a pnpm dependency path, in any
// of the forms splitLockKey reads, kept without a leading `/`, without its suffix too, and as a
// name and version. Current pnpm writes the file as JSON, which is read for its `skipped` array of
// strings only when it is strict JSON with no repeated top-level key, and is not modeled
// otherwise. pnpm writes an array of strings and reads it as `new Set(modules?.skipped ?? [])`
// (readProjectsContext at v7.33.7 to v11.29.0), which throws for a number, a boolean, a timestamp
// or an object, so such a `skipped` makes the file malformed, and takes null, a string and an
// element of another type, null included, so those make it not modeled. A YAML plain value with a
// deeper line after it, which js-yaml folds into it as a string, is not modeled. Earlier versions write it
// as YAML, which a line scanner reads: `skipped: []`, or `skipped:` at column 0 followed by one
// `- ` item per line, quoted or not, until the next key at column 0. An item js-yaml reads as null
// or another type than a string, and any other line under it, is not modeled. js-yaml can write a
// top-level list's items at column 0, so a `-` line at column 0 is accepted under any key with no
// value. A YAML file with a tab-indented line js-yaml refuses is malformed. A line at column 0
// that is neither a key nor an item of an open list, an indented line before the first key and a
// file with no top-level key, an empty one included, are not modeled, because pnpm always writes
// layoutVersion and skipped (writeModulesManifest in pnpm's modules-yaml). Any other form outside the block forms pnpm's
// js-yaml dump writes, such as a flow collection other than `{}` or `[]`, a document marker, an
// anchor or a line yamlNesting refuses, is not modeled, whether js-yaml reads it or refuses it. A file with no `skipped` key skipped nothing. A named registry's prefix
// is removed from a path, as parsePnpm removes it from a key. At most maxRecordsPerFile items are
// read.
func parsePnpmModules(data []byte) parseResult {
	data = devclients.StripBOM(data)
	result := parseResult{Skipped: make(map[string]bool), SkippedKeys: make(map[string]string)}
	var budget recordBudget
	skip := func(depPath string) bool {
		if !budget.record() {
			return false
		}
		name, version := splitLockKey(withoutRegistryHost(depPath))
		// A package from a named registry, `fsevents@work:2.3.3`, is listed at the version after
		// the registry name, as parsePnpm lists it.
		if registryName, qualified := pnpmRegistryQualified(version); qualified {
			version = pnpmStripPeers(version[len(registryName)+1:], false)
		}
		nameVersion := ""
		if validVersion(version) {
			nameVersion = name + "\x00" + version
			result.Skipped[nameVersion] = true
		}
		// A package from a source other than a registry, such as `foo@file:../foo.tgz`, has no
		// version in its path, only a location, so lock.yaml's entry for it is matched by its key.
		result.SkippedKeys[strings.TrimPrefix(depPath, "/")] = nameVersion
		return true
	}
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		// pnpm 10 reads the file with js-yaml 4.1.0, which reads a document starting with `{` as
		// a YAML flow mapping, and pnpm 11 tries JSON.parse first and falls back to js-yaml. A
		// flow mapping takes more than JSON, such as plain keys, a trailing comma or a comment,
		// and js-yaml refuses a repeated key at any depth and a key whose colon is on a later
		// line, which JSON.parse takes. So only strict JSON that js-yaml also reads is read, and
		// any other such file is not modeled, which leaves lock.yaml's rows incomplete.
		if unread, isUnread := malformedJSON(data); isUnread {
			return parseResult{FormUnmodeled: true, ErrorLine: unread.ErrorLine}
		}
		if line := jsonYAMLRefusal(data, &budget); line > 0 {
			return parseResult{FormUnmodeled: true, ErrorLine: line}
		}
		if budget.namesSpent {
			budget.mark(&result)
			return result
		}
		// An absent key skipped nothing. pnpm builds a Set of the list, `new Set(modules?.skipped
		// ?? [])` (readProjectsContext at v7.33.7 to v11.29.0), which throws for a number, a
		// boolean or an object, so such a `skipped` is malformed. It takes null as an empty list,
		// a string as a list of its characters and an element of any type, which pnpm's writer
		// never writes, so those are not modeled.
		skipped := jsonMember(data, "skipped")
		switch {
		case skipped == nil:
		case jsonNull(skipped), skipped[0] == '"':
			return parseResult{FormUnmodeled: true}
		case skipped[0] != '[':
			return parseResult{Malformed: true}
		}
		unmodeled := false
		jsonElements(skipped, func(element []byte) bool {
			// null decodes into a string without an error, so it is told by its bytes. A path
			// with an unpaired surrogate escape, which Go's decoder reads as U+FFFD, could match a
			// lock.yaml key pnpm keeps apart from it, so it is not modeled either.
			var depPath string
			unmodeled = jsonNull(element) || json.Unmarshal(element, &depPath) != nil ||
				!surrogatesPaired(element)
			return !unmodeled && skip(depPath)
		})
		if unmodeled {
			return parseResult{FormUnmodeled: true}
		}
		budget.mark(&result)
		return result
	}
	// js-yaml refuses a NUL anywhere in the file, a comment included, and a control character
	// in a scalar (yamlUnprintableLine), which the scan would skip or read as text, so such a
	// file is not modeled.
	if line := yamlUnprintableLine(data); line > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	// inList is set under a top-level key with no value, whose list items js-yaml can write at
	// column 0, and inSkipped under `skipped:`, whose items are read. skippedLine is the line of a
	// `skipped:` with no value until an item under it is read, because js-yaml reads such a key with
	// no item as null, which pnpm reads as an empty list and never writes, as it writes
	// `skipped: []` for one, so such a key is not modeled.
	inSkipped, inList, sawKey, malformedLine, skippedLine := false, false, false, 0, 0
	// unmodeledLine is the line of a form js-yaml reads that the scan does not model, which stops
	// it, so the file lists nothing and is no refusal.
	unmodeledLine := 0
	// skippedColumn is the column of the first item under `skipped:`, or -1 before it. js-yaml
	// reads a sequence's items at that column only (readBlockSequence), so an item at another is
	// refused.
	skippedColumn := -1
	// pnpm reads the file with js-yaml (read-yaml-file in readModulesManifest), which refuses a
	// repeated key, and an error other than a missing file stops the install, so a repeated key,
	// such as two top-level `skipped:` lists, is malformed. keyStack checks every key, top-level
	// ones included, after a plain key js-yaml reads as another type is left unmodeled, so a
	// quoted `"~"` and a plain `~`, which js-yaml keys as `~` and `null`, are no repeat.
	var keyStack pnpmKeyStack
	nesting := newYAMLNesting(&budget)
	comments := 0
	// blockKey is the indentation of the key whose block scalar is open, or -1, and blockText its
	// content's indentation once known.
	blockKey, blockText := -1, 0
	// typedLine is the line of a `skipped:` whose plain value js-yaml reads as a number, a
	// boolean or a timestamp when it is the whole scalar, until the next line that is not blank
	// shows whether it is. js-yaml folds a later line deeper than column 0, after any blank ones,
	// into the scalar as more text (readPlainScalar at 4.1.0), so `skipped: 123` followed by
	// `  more` is the string "123 more", which pnpm's Set takes, and is not modeled. A comment
	// line, a line at column 0, a tab-led one included, or the file's end ends the scalar, so the
	// value is the typed one or js-yaml refuses the file, and either way it is malformed.
	typedLine := 0
	forEachLine(data, func(number int, line string) bool {
		if typedLine > 0 {
			switch trimmed := strings.Trim(line, " \t"); {
			case trimmed == "":
				return true
			case trimmed[0] == '#' || line[0] != ' ':
				malformedLine = typedLine
			default:
				unmodeledLine = number
			}
			return false
		}
		// A block scalar's content lines are text, a `#` in them included. A line after the
		// content deeper than the scalar's key, which js-yaml refuses as bad indentation, is no
		// tab, escape or repeat, so it is not modeled, as in pnpm-lock.yaml.
		switch content, refused := yamlBlockContent(line, &blockKey, &blockText); {
		case refused:
			unmodeledLine = number
			return false
		case content:
			return true
		}
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE).
		trimmed := strings.Trim(line, " \t")
		// A comment after a line's content, which pnpm never writes, is cut off, and the file is
		// flagged.
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		// A quoted scalar pnpm writes closes on its line, and pnpm writes no anchor, alias or tag
		// (scanYAMLLine), which js-yaml reads. pnpm reads the file with js-yaml 4.1.0
		// (read-yaml-file 2.1.0 and later), so a line is checked by its rules: an escape YAML does
		// not define is malformed, and any other form the check does not read, whether js-yaml
		// reads it or refuses it, such as an explicit key that is empty, a quoted scalar still open
		// at the line's end or text after a closed one, is not modeled.
		if property {
			unmodeledLine = number
			return false
		}
		// js-yaml reads a line deeper than a plain scalar's key or dash as more of that scalar's
		// text (readPlainScalar at 4.1.0), quotes and backslashes included, so such a line is not
		// modeled before its quotes are checked, as yamlNesting finds below.
		if trimmed != "" && trimmed[0] != '#' && !nesting.lost && nesting.closed >= 0 && nesting.closedPlain &&
			len(line)-len(strings.TrimLeft(line, " ")) > nesting.closed {
			unmodeledLine = number
			return false
		}
		if trimmed != "" {
			switch yamlLineVerdictV4(trimmed) {
			case yamlNestingRead:
			case yamlNestingMalformed:
				malformedLine = number
				return false
			default:
				unmodeledLine = number
				return false
			}
		}
		// pnpm writes the file with js-yaml's dump and no flowLevel (YAML_OPTS in modules-yaml),
		// which writes a collection in flow style only when it is empty, as `{}` or `[]`
		// (writeNode in dumper.js at 4.1.0), so any other flow collection, as a key, a value, a
		// sequence item, an explicit value or a line of its own, is not modeled, and no flow
		// mapping's keys need checking for a repeat. A node that starts with `,`, `]`, `}`, `%`,
		// `@` or a backtick, which js-yaml refuses (yamlNodeRefused), is not modeled either, as
		// yamlLineVerdictV4 has read above.
		flowValue := yamlFlowValue(trimmed)
		if flowValue != "" &&
			(flowValue[0] == '{' || flowValue[0] == '[') && flowValue != "{}" && flowValue != "[]" {
			unmodeledLine = number
			return false
		}
		// pnpm writes every key as a plain or quoted block key, `key:` (writeBlockMapping in
		// dumper.js at 4.1.0), and an explicit `? key` only for one longer than 1,024 characters,
		// so an explicit key or the `:` line of its value, at any column, is not modeled. An item
		// of the `skipped` list is checked by the list's own rule below.
		if _, explicitValue := cutSeparator(trimmed); (explicitValue || yamlExplicitKey(line)) &&
			(!inSkipped || !yamlDashLine(strings.TrimLeft(line, " "))) {
			unmodeledLine = number
			return false
		}
		lineIndent := len(line) - len(strings.TrimLeft(line, " "))
		// pnpm writes one document with no marker, and js-yaml reads a marker at column 0, `---`
		// before the first content or `---` or `...` before white space or the line's end
		// anywhere, and refuses a second document (loadDocuments at 4.1.0), so a line at column 0
		// that starts with either is not modeled, whatever follows it.
		if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "...") {
			unmodeledLine = number
			return false
		}
		// A tab in a block collection's indentation is refused (readBlockMapping and
		// readBlockSequence at 4.1.0), but after spaces deeper than an empty key's column js-yaml
		// reads a flow collection or a scalar as that key's value, after spaces deeper than a plain
		// scalar's key it reads the line as more of that scalar, and before the first key it
		// refuses the line as text after the document's end, not for the tab, as pnpm-lock.yaml's
		// scanner reads them, so each of those is not modeled.
		if trimmed != "" && trimmed[0] != '#' && strings.TrimLeft(line, " ")[0] == '\t' {
			if !sawKey || nesting.closed >= 0 && nesting.closedPlain && lineIndent > nesting.closed ||
				nesting.pending >= 0 && lineIndent > nesting.pending &&
					!yamlBlockAfterTab(strings.TrimLeft(trimmed, " \t")) {
				unmodeledLine = number
			} else {
				malformedLine = number
			}
			return false
		}
		// js-yaml writes a multi-line string as a block scalar, read here as text once its header
		// line has had every check below, a `skipped:` header refused as no list. One in the
		// `skipped` list is no item, and is refused there.
		// js-yaml's dump writes a multi-line string in a list as `- |-`, whose content is deeper
		// than the dash.
		indicator, block, blockAt := 0, false, 0
		// An explicit key's value, after `: `, is read as the line's, and a block scalar as that
		// value is the key's, at the line's indentation.
		field, compact := cutSeparator(trimmed)
		if !compact {
			field = trimmed
		}
		if item, dash := yamlSequenceItem(field); trimmed != "" {
			offset := len(trimmed) - len(field)
			if _, raw, separated := splitKeyRaw(item); separated {
				indicator, block = yamlBlockHeader(raw)
				blockAt = lineIndent + len(trimmed) - len(item)
			} else if dash >= 0 {
				indicator, block = yamlBlockHeader(item)
				blockAt = lineIndent + offset + dash
			} else if compact {
				indicator, block = yamlBlockHeader(item)
				blockAt = lineIndent
			}
		}
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		// A line with only Unicode spaces is a plain scalar where js-yaml wants a mapping entry,
		// which pnpm never writes.
		case strings.TrimFunc(trimmed, javascriptSpace) == "":
			unmodeledLine = number
			return false
		// pnpm writes the top-level mapping at column 0, and js-yaml reads one at any column, so
		// an indented first line, a column-0 sequence item where no list is open, and a column-0
		// line that is not a key are not modeled. A `-` starts a sequence item only before a
		// space, a tab or the line's end, so `-foo: 1` is a key (readPlainScalar at 4.1.0).
		case !sawKey && line[0] == ' ', yamlDashLine(line) && !inList:
			unmodeledLine = number
			return false
		case line[0] != ' ' && !yamlDashLine(line):
			if skippedLine > 0 {
				unmodeledLine = skippedLine
				return false
			}
			key, value, ok := splitKeyValue(trimmed)
			if !ok {
				unmodeledLine = number
				return false
			}
			sawKey, inList = true, value == ""
			inSkipped = key == "skipped" && value == ""
			if inSkipped {
				skippedLine, skippedColumn = number, -1
			}
			// pnpm's `new Set(modules?.skipped ?? [])` throws for a value js-yaml reads as a
			// boolean, a number, a timestamp or a mapping, as for the JSON form, so `skipped: true`
			// or `skipped: {}` is malformed. It takes null as an empty list and a string, plain,
			// quoted or a block scalar, as a list of its characters, so any other value is not
			// modeled. The value is compared as written, so a quoted `"[]"` is a string. After a
			// flow `{}`, or a comment after a plain value, js-yaml reads no more of the value and
			// refuses a deeper line as bad indentation (readBlockMapping at 4.1.0), so the file is
			// malformed at once, and any other typed plain value waits for the next line.
			if _, raw, _ := splitKeyRaw(trimmed); key == "skipped" {
				value := strings.Trim(raw, " \t")
				typed := yamlNonStringRe.MatchString(value) && !strings.HasSuffix(value, "_")
				switch {
				case value == "" || value == "[]":
				case value == "{}" || typed && found:
					malformedLine = number
					return false
				case typed:
					typedLine = number
				default:
					unmodeledLine = number
					return false
				}
			}
		case inSkipped:
			// js-yaml writes a top-level list's items at column 0 or indented, as `- item` with a
			// plain or quoted scalar on the dash's line, and nothing else under it. Any other line
			// there, such as `[]` on the line after `skipped:`, a bare `-` with its scalar on the
			// next line, a deeper line js-yaml folds into the item above, an item at another
			// column, or an item that is a mapping, a flow collection or a nested list, is not
			// modeled, whether js-yaml reads it or refuses it. An item in that form that js-yaml
			// reads as null or as another type than a string, which pnpm keeps in its Set of
			// skipped paths and never writes, is not modeled too.
			// js-yaml takes a space or a tab after the dash as separation before a scalar.
			item, found := strings.CutPrefix(trimmed, "- ")
			if !found {
				item, found = strings.CutPrefix(trimmed, "-\t")
			}
			// js-yaml skips the spaces and tabs after the dash before the item.
			item = strings.TrimLeft(item, " \t")
			column := len(line) - len(strings.TrimLeft(line, " "))
			if skippedColumn < 0 {
				skippedColumn = column
			}
			if !found || !yamlStringItem(item) || column != skippedColumn {
				unmodeledLine = number
				return false
			}
			if !yamlScalarItem(item) {
				unmodeledLine = number
				return false
			}
			skippedLine = 0
			if !budget.recordsSpent {
				skip(unquote(item))
			}
		}
		// js-yaml nests block collections by column, and yamlNesting refuses a line at a column no
		// open collection takes, such as a key under a plain scalar, a field deeper than its
		// mapping's others or a `:` with no `? key` before it, and leaves a line js-yaml folds
		// into a plain scalar unmodeled, each not modeled here. Its one malformed line is a tab
		// before a block collection on the line, as in `-\ta: 1`, which js-yaml refuses.
		if trimmed != "" && trimmed[0] != '#' {
			switch verdict, _ := nesting.line(nesting.shapeOf(trimmed, lineIndent, yamlExplicitKey(line))); verdict {
			case yamlNestingRead:
			case yamlNestingMalformed:
				malformedLine = number
				return false
			default:
				unmodeledLine = number
				return false
			}
		}
		// js-yaml refuses a key repeated in any block mapping (storeMappingPair from
		// readBlockMapping at 4.1.0), nested ones included, so every key is checked in the
		// mapping open at its column, compared decoded, as pnpmKeyStack does for pnpm-lock.yaml:
		// a key after a dash starts a mapping. A plain key js-yaml reads as another type than a
		// string, which can repeat a key spelled otherwise, is not modeled.
		if trimmed != "" && trimmed[0] != '#' {
			keyStack.close(lineIndent)
			field, compact := cutSeparator(trimmed)
			if !compact {
				field = trimmed
			}
			item, dash := yamlSequenceItem(field)
			key, _, separated := splitKeyRaw(item)
			typed := separated && yamlPlainKeyTyped(item, key)
			switch {
			case typed:
				unmodeledLine = number
				return false
			case separated && keyStack.key(key, lineIndent+len(trimmed)-len(item), dash >= 0 || compact, &budget):
				malformedLine = number
				return false
			}
		}
		if block {
			blockKey = blockAt
			if blockText = 0; indicator > 0 {
				blockText = blockKey + indicator
			}
		}
		return true
	})
	if unmodeledLine == 0 && malformedLine == 0 {
		unmodeledLine = skippedLine
		malformedLine = typedLine
	}
	if unmodeledLine > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: unmodeledLine}
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	// pnpm always writes layoutVersion and skipped, so a file with no key, an empty one included,
	// is not one it wrote. js-yaml reads an empty or comment-only file as undefined, which
	// readModulesManifest returns at v8.15.9 and later and throws for at v7.33.7, reading its
	// virtualStoreDir, so the file is not modeled.
	if !sawKey {
		return parseResult{FormUnmodeled: true}
	}
	result.CommentLines = comments
	budget.mark(&result)
	return result
}

// jsonYAMLRefusal returns the 1-based line of the first form in the valid JSON document data that
// js-yaml 4.1.0 refuses and JSON.parse reads, or 0: a key repeated in an object at any depth,
// compared decoded (storeMappingPair in loader.js), or a line break between a key and its colon,
// since readFlowCollection takes the colon only on the key's line and then throws "missed comma
// between flow collection entries". It also returns the line of a key jsonKey refuses. data
// passed malformedJSON, so it nests at most maxJSONDepth deep and the walk keeps one reusable key
// set per depth. Each key costs one name from budget, and a spent budget stops the walk with 0.
func jsonYAMLRefusal(data []byte, budget *recordBudget) int {
	// isObject and expectKey describe each open collection, and keySets[depth] holds the keys of
	// the object open at that depth, cleared when an object opens there.
	var isObject, expectKey [maxJSONDepth + 1]bool
	var keySets [maxJSONDepth + 1]map[string]bool
	depth := 0
	for index := 0; index < len(data); {
		switch char := data[index]; char {
		case '{', '[':
			depth++
			isObject[depth], expectKey[depth] = char == '{', char == '{'
			if char == '{' && keySets[depth] != nil {
				clear(keySets[depth])
			}
			index++
		case '}', ']':
			depth--
			index++
		case ',':
			expectKey[depth] = isObject[depth]
			index++
		case '"':
			end := jsonSkip(data, index)
			if depth > 0 && isObject[depth] && expectKey[depth] {
				expectKey[depth] = false
				if !budget.name() {
					return 0
				}
				// js-yaml reads a key with an unpaired surrogate escape as a string with a lone
				// surrogate, which Go's decoder reads as U+FFFD, so whether it repeats another key
				// is not established and the record is not modeled from its line.
				key, keyRead := jsonKey(data[index:end])
				if !keyRead {
					return lineAt(data, int64(index))
				}
				if keySets[depth] == nil {
					keySets[depth] = make(map[string]bool)
				}
				if keySets[depth][key] {
					return lineAt(data, int64(index))
				}
				keySets[depth][key] = true
				if colon := jsonSpace(data, end); bytes.ContainsAny(data[end:colon], "\r\n") {
					return lineAt(data, int64(colon))
				}
			}
			index = end
		default:
			index++
		}
	}
	return 0
}
