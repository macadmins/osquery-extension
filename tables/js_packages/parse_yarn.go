package js_packages

import (
	"bytes"
	"net/url"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/macadmins/osquery-extension/pkg/devclients"
)

// yarnEntry is one entry of a yarn.lock as the line scanner read it. name and spec are the first
// descriptor of the entry's header, and descriptors the descriptors in it that are kept.
// dependencies are the `name: range` lines of its `dependencies`, as yarnDescriptor writes them.
type yarnEntry struct {
	name, spec string
	// packageName is Classic's `name` field, which implodeEntry in yarnpkg/yarn's lockfile writes
	// when the manifest's name is not the one its descriptor names (see classicName).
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
	// descriptors. keysPartial is set when the key cap kept only some of Classic's.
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

// yarnBerryMarkerLine reports whether a line is Berry's `__metadata:` key, plain or quoted.
// js-yaml 3 and 4 read spaces and tabs before a plain key's colon, and after it, as separation,
// so they may surround the colon. Leading tabs are allowed, and leading spaces are not, as such a
// line is nested.
func yarnBerryMarkerLine(line []byte) bool {
	// A key after spaces is nested, as a mapping under a Classic entry can be, so it does not mark
	// the file, and the spaces are looked at before yarnQuotedOrPlain trims them.
	if bytes.HasPrefix(line, []byte(" ")) {
		return false
	}
	// js-yaml 3 reads a tab-led `__metadata:` at indentation 0, and js-yaml 4 refuses the tab,
	// which the tab check reports, so the line still marks the file as Berry.
	// js-yaml 3 skips spaces after a leading tab too, still at indentation 0.
	if bytes.HasPrefix(line, []byte("\t")) {
		line = bytes.TrimLeft(line, " \t")
	}
	// A comment after the colon, which needs a space or a tab before its `#`, is not part of the
	// key, as `__metadata:\t# format` shows. The key itself has no `#`.
	for index := 1; index < len(line); index++ {
		if line[index] == '#' && (line[index-1] == ' ' || line[index-1] == '\t') {
			line = line[:index]
			break
		}
	}
	key, colon := bytes.CutSuffix(bytes.TrimRight(line, " \t\r"), []byte(":"))
	// js-yaml decodes a quoted key, so `"__metadata":` is the same key, which Yarn's reader keeps
	// the last of.
	return colon && yarnQuotedOrPlain(string(key)) == strings.TrimSuffix(yarnBerryMarker, ":")
}

// yarnMetadataValueLine returns the first line of a yarn.lock that is `__metadata`, plain or
// quoted, at column 0 with a value on its line, such as a flow collection, an anchor, an alias or
// a tag, which js-yaml 3.14.1 reads (composeNode) and Berry never writes, or 0. Only a line containing
// `__metadata`, or a double-quoted one with an escape, such as `"\x5f_metadata"`, which js-yaml
// decodes to the same key (readDoubleQuotedScalar), is converted to a string, so a Classic file
// costs no allocation for its other lines.
func yarnMetadataValueLine(data []byte) int {
	for number := 1; len(data) > 0; number++ {
		var line []byte
		line, data = nextLine(data)
		if len(line) == 0 || line[0] == ' ' {
			continue
		}
		// js-yaml 3 reads a key after leading tabs, and spaces after them, at indentation 0, as
		// yarnBerryMarkerLine does.
		if line[0] == '\t' {
			if line = bytes.TrimLeft(line, " \t"); len(line) == 0 {
				continue
			}
		}
		// A key that decodes to `__metadata` has no quote of its own, so its closing quote is the
		// first after its opening one, and with each character escaped in at most 10 bytes it
		// ends within maxEscapedMetadataKey bytes, so only that much is decoded first.
		if !bytes.Contains(line, []byte("__metadata")) {
			end := bytes.IndexByte(line[1:], '"') + 1
			if line[0] != '"' || end <= 0 || end > maxEscapedMetadataKey ||
				yarnQuotedOrPlain(string(line[:end+1])) != "__metadata" {
				continue
			}
		}
		text, _ := cutTrailingComment(string(line))
		key, raw, separated := splitKeyRaw(strings.TrimLeft(text, " \t"))
		if key == "__metadata" && separated && strings.Trim(raw, " \t") != "" {
			return number
		}
	}
	return 0
}

// maxEscapedMetadataKey bounds a double-quoted key's length in bytes, quotes included, that can
// decode to `__metadata`: 10 characters, each at most a 10-byte `\U` escape.
const maxEscapedMetadataKey = 2 + 10*10

// yarnHiddenRootLine returns the line of a yarn.lock's first content line, neither blank nor a
// comment, when js-yaml 3.14.1 reads it as something other than a key at column 0: indented with
// a space, a flow mapping, a directive or a document start marker (readDocument and composeNode),
// after any tabs, which js-yaml 3 skips at indentation 0. It also returns the line of any content
// line at column 0, or after tabs, that starts with an anchor, an alias or a tag, or with a flow
// collection js-yaml reads as a mapping key, such as `[__metadata]:`, which storeMappingPair turns
// into the string `__metadata`, as any of them can hold `__metadata`. It returns 0 otherwise. Only
// a line starting with `[` is converted to a string, so a Classic file costs no allocation.
func yarnHiddenRootLine(data []byte) int {
	first := true
	for number := 1; len(data) > 0; number++ {
		var line []byte
		line, data = nextLine(data)
		content := bytes.TrimLeft(line, " \t")
		if len(content) == 0 || content[0] == '#' {
			continue
		}
		if first && (line[0] == ' ' || strings.IndexByte("{%", content[0]) >= 0 ||
			bytes.HasPrefix(content, []byte("---"))) {
			return number
		}
		first = false
		if line[0] != ' ' && (strings.IndexByte("&*!", content[0]) >= 0 ||
			content[0] == '[' && yamlFlowKey(string(content))) {
			return number
		}
	}
	return 0
}

// yarnQuotedOrPlain returns a key as js-yaml decodes it: a quoted one that closes unquoted, and
// any other as written.
func yarnQuotedOrPlain(key string) string {
	key = strings.Trim(key, " \t")
	if key != "" && (key[0] == '"' || key[0] == '\'') && yarnQuotedScalar(key) {
		return unquote(key)
	}
	return key
}

// yarnBerryExplicitMarker reports whether a line is `__metadata` as an explicit key in the form
// yamlExplicitKeyRead reads at column 0, `? __metadata`, quoted or not, with any comment cut as
// the main scan cuts it, which js-yaml reads as the same key, so it marks the file as Berry. The
// main scan checks the `:` line after it.
func yarnBerryExplicitMarker(line []byte) bool {
	if !bytes.HasPrefix(line, []byte("? ")) {
		return false
	}
	text := string(line)
	if !yamlExplicitKeyRead(text, 0) {
		return false
	}
	key, _, _ := scanYAMLLine(text)
	return yarnQuotedOrPlain(key[len("? "):]) == strings.TrimSuffix(yarnBerryMarker, ":")
}

// yarnExplicitLine returns the first line of a yarn.lock with an explicit key, as yamlExplicitKey
// reads it, or 0. Only a line whose content starts with `?` or `-` is converted to a string, so a
// Classic file costs no allocation.
func yarnExplicitLine(data []byte) int {
	for number := 1; len(data) > 0; number++ {
		var line []byte
		line, data = nextLine(data)
		if content := bytes.TrimLeft(line, " \t"); len(content) > 0 &&
			(content[0] == '?' || content[0] == '-') && yamlExplicitKey(string(line)) {
			return number
		}
	}
	return 0
}

// yarnBerryVersions are the `__metadata` versions Yarn Berry writes, LOCKFILE_VERSION in
// packages/yarnpkg-core/sources/Project.ts at its release tags: 3 in 2.0 release candidates, 4 in
// 2.x and 3.0, 5 in 3.1, 6 in 3.2 and later 3.x, 7 in 4.0 release candidates, 8 in 4.0 to 4.13, 9
// in 4.14 and 10 from 4.15. Another version is one this table has not seen.
var yarnBerryVersions = map[string]bool{"3": true, "4": true, "5": true, "6": true, "7": true,
	"8": true, "9": true, "10": true}

// yarnBareRangeVersions are the `__metadata` versions Yarn 2 and 3 write, the only ones whose
// header parts can have a bare range (yarnHeaderPartForm).
var yarnBareRangeVersions = map[string]bool{"3": true, "4": true, "5": true, "6": true}

// yarnLegacyMarkerLine returns the line of the `#` that starts the `# yarn lockfile v1` comment
// that makes Berry's parseSyml read a file with its own grammar instead of js-yaml (LEGACY_REGEXP,
// `/^(#.*(\r?\n))*?#\s+yarn\s+lockfile\s+v1\r?\n/i`, in syml.ts at @yarnpkg/cli/4.9.2), or 0. It
// matches on the file as Yarn reads it, byte order mark included: column-0 comment lines from the
// file's start up to one that is `#`, one or more JavaScript white space characters, line breaks
// included, `yarn`, white space, `lockfile`, white space and `v1` in any ASCII case, and a LF or a
// CR LF. The expression ends a leading comment only at a LF or a CR LF, as its `.` stops at every
// line terminator. A leading comment that ends at a lone CR, a U+2028 or a U+2029 is also taken
// here, so a marker after one makes the file unmodeled rather than read, whichever reader Yarn
// picks. The line is counted as forEachLine counts lines, so a lone CR starts one and a U+2028 or
// a U+2029 does not.
func yarnLegacyMarkerLine(data []byte) int {
	for number := 1; len(data) > 0 && data[0] == '#'; {
		if yarnLegacyMarkerAt(data[1:]) {
			return number
		}
		index := 1
		for index < len(data) {
			char, size := utf8.DecodeRune(data[index:])
			if char == '\n' || char == '\r' || char == '\u2028' || char == '\u2029' {
				break
			}
			index += size
		}
		switch rest := data[index:]; {
		case bytes.HasPrefix(rest, []byte("\r\n")):
			data, number = rest[2:], number+1
		case len(rest) > 0 && (rest[0] == '\n' || rest[0] == '\r'):
			data, number = rest[1:], number+1
		case len(rest) > 0:
			// A U+2028 or a U+2029, which the scan above stopped at, is three bytes.
			data = rest[3:]
		default:
			return 0
		}
	}
	return 0
}

// yarnLegacyMarkerAt reports whether text, which follows a `#`, is the rest of LEGACY_REGEXP's
// marker line.
func yarnLegacyMarkerAt(text []byte) bool {
	for _, word := range []string{"yarn", "lockfile", "v1"} {
		spaces := 0
		for len(text) > 0 {
			char, size := utf8.DecodeRune(text)
			if !jsWhiteSpace(char) {
				break
			}
			text, spaces = text[size:], spaces+1
		}
		// A slice as long as the word in bytes matches it only when it is ASCII.
		if spaces == 0 || len(text) < len(word) || !strings.EqualFold(string(text[:len(word)]), word) {
			return false
		}
		text = text[len(word):]
	}
	text = bytes.TrimPrefix(text, []byte("\r"))
	return len(text) > 0 && text[0] == '\n'
}

// jsWhiteSpace reports whether a character matches `\s` in a JavaScript regular expression.
func jsWhiteSpace(char rune) bool {
	switch char {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f',
		'\u205f', '\u3000', '\ufeff':
		return true
	}
	return char >= '\u2000' && char <= '\u200a'
}

// parseYarn reads the packages of a yarn.lock. Yarn Classic (v1) and Yarn Berry (2 and later)
// both write an indentation-based file of one entry per header line, and a Berry file starts its
// own section with `__metadata:`, which is how the two are told apart. A file without it is read
// by parseYarnClassic. In Berry, any line the scan cannot confirm as a form it reads, such as a
// line at column 0 that does not end with a colon, makes the file not modeled, so no entry is
// lost without a count, and only an escape YAML does not define in a double-quoted scalar, or
// content after a document's end, which js-yaml refuses wherever they are, makes it malformed. A
// line starting `? ` followed by a line containing only `:` is also a header, because Berry's
// stringifySyml writes a header longer than 1,024 characters that way.
func parseYarn(data []byte) parseResult {
	written := data
	data = devclients.StripBOM(data)
	berry := false
	// The marker is compared without converting each line to a string, so this pass allocates
	// nothing.
	for rest := data; len(rest) > 0 && !berry; {
		var line []byte
		line, rest = nextLine(rest)
		berry = yarnBerryMarkerLine(line) || yarnBerryExplicitMarker(line)
	}
	// A file that does not mark itself as Berry may still be read by Berry's js-yaml, which reads
	// a file without Classic's marker comment with it (parseSyml in syml.ts), and Classic never
	// writes an explicit key, so a file with one in any form is undecided rather than malformed.
	if !berry {
		if explicit := yarnExplicitLine(data); explicit > 0 {
			return parseResult{Undecided: true, ErrorLine: explicit}
		}
		// `__metadata` with a value on its line, such as `__metadata: {version: 8}` or
		// `__metadata: &m`, is the same key to js-yaml, so Berry reads the file, which is not
		// modeled.
		if valued := yarnMetadataValueLine(data); valued > 0 {
			return parseResult{FormUnmodeled: true, ErrorLine: valued}
		}
		// Without Classic's marker comment, a root mapping js-yaml reads indented, as a flow
		// mapping, after an anchor, a tag, a directive or `---` (readDocument at 3.14.1 reads the
		// root node at any column), or a later column-0 key with an anchor, an alias, a tag or a flow
		// collection, can hold `__metadata` and Berry's entries, which Berry never writes, so it is
		// not modeled.
		if root := yarnHiddenRootLine(data); root > 0 && !classicHasMarker(data) {
			return parseResult{FormUnmodeled: true, ErrorLine: root}
		}
		// Without Classic's marker comment Berry reads the file with js-yaml 3.14.1, which reads
		// forms neither the Classic grammar nor the checks above model, such as a second key on a
		// line after a quoted value or `? __metadata` after a key's colon, so a file the Classic
		// reader refuses is not modeled rather than malformed.
		result := parseYarnClassic(data)
		if result.Malformed && !classicHasMarker(data) {
			result.Malformed, result.FormUnmodeled = false, true
		}
		return result
	}
	// Berry reads a file whose leading comments end in Classic's marker comment with its own
	// grammar, not js-yaml (parseSyml in syml.ts), which refuses forms js-yaml reads and reads
	// others js-yaml refuses, so such a file is not modeled.
	if marker := yarnLegacyMarkerLine(written); marker > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: marker}
	}
	// Berry reads a file without Classic's marker comment with js-yaml 3.14.1 (parseSyml in
	// syml.ts), which refuses a NUL anywhere in the file, a comment included, and a control
	// character in a scalar (yamlUnprintableLine), so such a file is not modeled.
	if line := yamlUnprintableLine(data); line > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	}
	var entries []*yarnEntry
	declared := ""
	// metadataLine and versionLine are the lines of the last `__metadata` key and of its version.
	metadataLine, versionLine := 0, 0
	sawContent := false
	var current *yarnEntry
	inDependencies, inMetadata := false, false
	// metadataIndent is the indentation of the first key under `__metadata`, or -1 before it.
	metadataIndent := -1
	// dependencyLines counts the lines read under an entry's `dependencies:`, and
	// scalarDependencies reports that the first of them was a scalar, not a mapping entry.
	dependencyLines, scalarDependencies := 0, false
	// malformedLine is the line of what js-yaml 3.14.1 refuses wherever it is: a bad escape in a
	// double-quoted scalar, or content after the document's end.
	malformedLine := 0
	// unmodeledLine is the line of a form the scan does not read, such as a `dependencies` key with a value on its line other than an
	// empty flow mapping, or of a header yarnHeaderPadded reports, both of which Berry never
	// writes.
	unmodeledLine := 0
	// endedLine is the line of a `...` that ended the document after its content.
	endedLine := 0
	// scalarLine is the line of a scalar as the first line under a header or `__metadata:`, until
	// the next content line decides it, and scalarInEntry reports that it is under a header, whose
	// mapping a later repeat of the header replaces, so a column-0 line after it, the next key, or
	// the file's end holds the verdict with that mapping.
	scalarLine, scalarInEntry := 0, false
	// plainOwner is the column of the key whose value the last content line wrote as a plain
	// scalar, on the key's line or as the first line under it, or -1.
	plainOwner := -1
	// tabLine is the first line with a tab Yarn's readers do not read the same way.
	tabLine := 0
	// opensMapping reports whether the last content line ended with a colon, so the next line can
	// start a mapping.
	opensMapping := false
	// lastSpaces is the indentation of the last content line.
	lastSpaces := 0
	// levels are the indentations of the Berry mappings open at the current line, the root's 0
	// first, read only before the first indentation tab. js-yaml sets a mapping's indentation from
	// the column of its first line, and Yarn writes 0, 2 and 4.
	levels := []int{0}
	// Berry writes a header longer than 1,024 characters as a YAML explicit key, `? header` with
	// `:` alone on the next line. explicitLine is the line of such a header until that `:` is read.
	// explicitUndecided is set when an explicit key in another form stopped the scan.
	explicitHeader, explicitLine, explicitUndecided := "", 0, false
	// Past maxRecordsPerFile records the scan reads on, for the metadata, without keeping another
	// entry. An entry's dependencies are kept, at most
	// maxRecordsPerFile of them, until the entry closes, because its resolution can come after
	// them. Only a workspace entry's are then kept, each counted as a declared name. Once the
	// declared names are spent, later entries are still read, with no descriptors or dependencies
	// kept, and the result is truncated because their relationships can be incomplete.
	var budget recordBudget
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
	// headerLine is the line of the open entry's header, or 0, headerKey its header as js-yaml
	// keys it, and resolved reports that the entry has a resolution. setupResolutions throws for
	// an entry with none ("Expected the lockfile entry to have a resolution field"), so such an
	// entry makes the file not modeled at its header's line. mappingVerdict is the line of the
	// first other form in the open entry's mapping that the scan does not model, such as a header
	// or resolution outside the descriptor form, a field value that is no string, or a dependency
	// range js-yaml reads as no string, or 0. parseSyml keeps the last mapping of a repeated key,
	// so every such verdict is held with its mapping: an entry with one, or with no resolution, is
	// recorded in refused when the next key at column 0 or the file's end closes it, and a later
	// header with the same key, whose mapping replaces it, removes it. At most maxRecordsPerFile
	// are recorded, past which one makes the file not modeled at once. entryClosed then opens the
	// entry whose header is on line, keyed key, or none for 0.
	headerLine, headerKey, resolved, mappingVerdict := 0, "", false, 0
	// legacyLine is the line of the first header with a bare range (yarnHeaderPartForm), which is
	// read only in a file whose `__metadata` version is 3 to 6. A repeat of a header has its key,
	// so it is bare too, and the line stands whichever mapping parseSyml keeps.
	legacyLine := 0
	refused := make(map[string]int)
	entryClosed := func(line int, key string) bool {
		if headerLine > 0 && (mappingVerdict > 0 || !resolved && tabLine == 0) {
			if mappingVerdict == 0 {
				mappingVerdict = headerLine
			}
			if len(refused) >= maxRecordsPerFile {
				unmodeledLine = mappingVerdict
				return false
			}
			refused[strings.Clone(headerKey)] = mappingVerdict
		}
		if line > 0 {
			delete(refused, key)
		}
		headerLine, headerKey, resolved, mappingVerdict = line, key, false, 0
		return true
	}
	// hold records a verdict at line on the open entry's mapping, which applies only when that
	// mapping is the one parseSyml keeps, and the scan reads on. Outside an entry it makes the
	// file not modeled at once.
	hold := func(line int) bool {
		if headerLine == 0 {
			unmodeledLine = line
			return false
		}
		if mappingVerdict == 0 {
			mappingVerdict = line
		}
		return true
	}
	comments := 0
	forEachLine(data, func(number int, line string) bool {
		// js-yaml's white space is a space or a tab only (is_WHITE_SPACE), so a line with only a
		// no-break or other Unicode space is content, not a blank line.
		trimmed := strings.Trim(line, " \t")
		// A comment after a line's content, which Yarn never writes, is cut off before any tab in
		// the line is weighed, and the file is flagged.
		written := line
		cut, found, property := scanYAMLLine(line)
		if found {
			comments++
			line, trimmed = cut, strings.Trim(cut, " \t")
		}
		if endedLine > 0 {
			if trimmed != "" && trimmed[0] != '#' {
				malformedLine = number
				return false
			}
			return true
		}
		// js-yaml 3.14.1 and 4.1.0 read a line deeper than a key whose value is a plain scalar as
		// more of that scalar, whatever it starts with or holds, until a `: ` or a ` #` ends it,
		// and refuse what follows the end (readPlainScalar, called from composeNode with the key's
		// column plus one). Blank lines between are folded in, and a comment line ends the scalar.
		// stringifySyml writes every scalar on its key's line and never folds one (syml.ts at
		// @yarnpkg/cli/4.9.2), so any content line deeper than such a key is not modeled, whether
		// js-yaml reads it as text or refuses it.
		if plainOwner >= 0 {
			if text := strings.Trim(written, " \t"); text != "" && text[0] != '#' {
				if len(written)-len(strings.TrimLeft(written, " ")) > plainOwner {
					unmodeledLine = number
					return false
				}
				plainOwner = -1
			}
		}
		// Berry writes a header longer than 1,024 characters as `? header` at column 0 with `:`
		// alone on the next line, and only that form is read, with spaces or tabs after the `:`,
		// which js-yaml 3 and 4 read as separation (is_WS_OR_EOL in readBlockMapping). Any other
		// explicit key, a tab in the `?` line, or another line after the key, leaves the file
		// undecided.
		if trimmed != "" && trimmed[0] != '#' {
			undecided := 0
			switch {
			case explicitLine > 0 && strings.TrimRight(line, " \t") != ":":
				undecided = explicitLine
			case explicitLine == 0 && yamlExplicitKey(written) && !yamlExplicitKeyRead(written, 0):
				undecided = number
			}
			if undecided > 0 {
				if tabLine == 0 || undecided < tabLine {
					tabLine = undecided
				}
				explicitUndecided = true
				return false
			}
		}
		// Before the first content, js-yaml 3.14.1 and 4.1.0 read `%` lines at column 0 as
		// directives, such as `%YAML 1.2`, and a column-0 `---` as the document's start marker,
		// with any text after it read as a comment or as content (readDocument), so `---#note`
		// is the marker and a comment. Berry writes neither, so such a line is not modeled.
		// js-yaml counts the spaces at a line's start as its indentation, the first line's in
		// loadDocuments and a later line's in skipSeparationSpace, and skips tabs after them
		// without counting them, so a `%` or `---` after leading tabs and no space is at column 0
		// too. A `%` after a leading space is content js-yaml refuses, which the scan below
		// refuses too.
		lead := strings.TrimLeft(line, " \t")
		if !sawContent && line != "" && line[0] != ' ' &&
			(strings.HasPrefix(lead, "%") || strings.HasPrefix(lead, "---")) {
			unmodeledLine = number
			return false
		}
		// After the content, js-yaml ends the document at a column-0 `...` alone or before white
		// space, skipping a comment after it, and refuses any content after it as a second
		// document (readDocument and loadDocuments at 3.14.1 and 4.1.0). Berry never writes the
		// marker, so it is not modeled, and `... foo`, or a later line that is not blank or a
		// comment, is refused.
		if sawContent && strings.HasPrefix(line, "...") && strings.TrimRight(line, " \t") == "..." {
			endedLine = number
			return true
		}
		// Berry's stringifySyml writes each quoted scalar and flow collection on one line, so a
		// line starts inside none, where the comment cut would misread it. Any line whose quoted
		// scalars and flow collections the scanner cannot confirm close on it in a form it reads
		// is not modeled, such as text after a closed one, which js-yaml 3.14.1 can read as a
		// second mapping entry on the line (readBlockMapping has no same-line check there). Only
		// an escape YAML does not define in a double-quoted scalar, which js-yaml refuses
		// wherever it is ("unknown escape sequence" in readDoubleQuotedScalar), is malformed.
		if verdict := yamlLineVerdict(trimmed); verdict != yamlNestingRead {
			if verdict == yamlNestingMalformed {
				malformedLine = number
			} else {
				unmodeledLine = number
			}
			return false
		}
		// stringifySyml writes no anchor, alias or tag (scanYAMLLine), which js-yaml 3.14.1 reads
		// (readAnchorProperty, readAlias, readTagProperty), an alias to an anchor before it
		// included, so read as text one could hide or invent a value, and it is not modeled.
		if property {
			unmodeledLine = number
			return false
		}
		// js-yaml refuses content after a later document separator on its line.
		if yamlSeparatorLine(line) {
			malformedLine = number
			return false
		}
		if tabLine == 0 && yarnTabRefused(line, levels) {
			unmodeledLine = number
			return false
		}
		// js-yaml 3 and 4 both read tabs before the `:` line of a `? header`, as js-yaml 4 does
		// not check indentation tabs while it reads an explicit key (readBlockMapping at 4.1.0).
		explicitColon := explicitLine > 0 && line != "" && line[0] != ' ' &&
			strings.Trim(line, " \t") == ":"
		if tabLine == 0 && !explicitColon && strings.IndexByte(line, '\t') >= 0 &&
			yarnTabUndecided(line) {
			tabLine = number
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		sawContent = true
		// js-yaml refuses a line between two open mappings' levels, and one deeper than the last
		// level after a value that is not plain, where no key opened a mapping. Both are refused
		// here, so a line is read at the level it is at.
		spaces := len(line) - len(strings.TrimLeft(line, " "))
		// After a scalar as the first line under a header or `__metadata:`, js-yaml 3.14.1 reads
		// a column-0 line as the next key, and refuses a deeper one after a quoted scalar ("bad
		// indentation of a mapping entry" in readBlockMapping). A deeper line after a plain one
		// was taken by plainOwner above.
		if scalarLine > 0 {
			if spaces > 0 || !scalarInEntry || !hold(scalarLine) {
				unmodeledLine = scalarLine
				return false
			}
			scalarLine, scalarInEntry = 0, false
		}
		// A sequence item at the column of the key the line above opened is that key's value, as
		// js-yaml 3.14.1 and 4.1.0 read a block sequence at its parent's indentation (composeNode),
		// which Berry never writes. At column 0 that is a header's or `__metadata`'s value, which a
		// later repeat of the key replaces, as parseSyml's `json` option keeps the last, so Yarn
		// can read the file.
		indentless := opensMapping && spaces == lastSpaces && yamlDashLine(trimmed)
		// previous is the column of the line above, the key a first line under it belongs to.
		previous := lastSpaces
		lastSpaces = spaces
		levelled := tabLine == 0 && line[spaces] != '\t'
		// pushed is set for the first line of a key's value on the lines below it, at a new level.
		pushed := false
		if levelled {
			// A line dedented past a level must be at one still open, whatever opened above.
			popped := false
			for levels[len(levels)-1] > spaces {
				levels, popped = levels[:len(levels)-1], true
			}
			if top := levels[len(levels)-1]; spaces > top && opensMapping && !popped {
				levels, pushed = append(levels, spaces), true
			} else if spaces != top {
				unmodeledLine = number
				return false
			}
		}
		opensMapping = strings.HasSuffix(trimmed, ":")
		// `?` starts an explicit key only before a space, a tab or the line's end, and `?a` is a
		// plain key (readBlockMapping in loader.js at 3.14.1 and 4.1.0).
		explicitKey := spaces == 0 && (trimmed == "?" || strings.HasPrefix(trimmed, "? ") ||
			strings.HasPrefix(trimmed, "?\t"))
		if !explicitKey {
			// A sequence item or a flow collection nested under an entry's field, `dependencies`
			// or a `__metadata` key, as the first line under a header or `__metadata` itself, or
			// a sequence item at the column of the key above it, is a node js-yaml 3.14.1 and
			// 4.1.0 read (readBlockSequence and readFlowCollection) and Berry never writes, so it
			// is not modeled, not refused, unless an item's mapping is one js-yaml refuses.
			// yamlLineVerdict has checked the line's quotes, escapes and flow collections already.
			deep := spaces >= 4
			if levelled && len(levels) > 1 {
				deep = spaces > levels[1]
			}
			if (deep || indentless || pushed) &&
				(yamlDashLine(trimmed) || trimmed[0] == '[' || trimmed[0] == '{') {
				unmodeledLine = number
				return false
			}
			// A key opens a mapping only with nothing after its colon but a comment, so a plain
			// value that ends with a colon, such as `languageName: node:`, does not, and js-yaml
			// refuses such a value, or one with a colon and a space inside it, on its line.
			key, raw, separated := splitKeyRaw(trimmed)
			opensMapping = separated && (raw == "" || raw[0] == '#')
			// A quoted value, of any field, must close with only escapes js-yaml reads, and an
			// indented plain key must not be empty or start with an indicator, which js-yaml
			// refuses or reads as something else.
			quotedValue := raw != "" && (raw[0] == '"' || raw[0] == '\'')
			// A quoted key or scalar with a bad escape, or with text after its closing quote
			// where no colon follows, is refused too, and so is a header at column 0 that is
			// plain and starts with an indicator.
			plainKey := trimmed[0] != '"' && trimmed[0] != '\''
			badKey := (spaces > 0 || !explicitColon) && plainKey &&
				(key == "" || yarnIndicator(key))
			if !separated && !plainKey && !yarnQuotedScalar(trimmed) {
				unmodeledLine = number
				return false
			}
			// A block scalar, such as `extra: |` with its text on the lines below, is a value
			// js-yaml reads (readBlockScalar) and Berry never writes, so it is not modeled.
			if _, block := yamlBlockHeader(raw); separated && block {
				unmodeledLine = number
				return false
			}
			// js-yaml 3.14.1 reads a `?` before a space, a tab or the line's end after a key's
			// colon, such as `extra: ? ignored`, as a null value followed by an explicit key in the
			// same mapping (readPlainScalar refuses the `?`, and readBlockMapping then reads it as
			// an explicit key), which Berry never writes, so it is undecided like any explicit key
			// in a form not read.
			if separated && (raw == "?" || strings.HasPrefix(raw, "? ") ||
				strings.HasPrefix(raw, "?\t")) {
				if tabLine == 0 || number < tabLine {
					tabLine = number
				}
				explicitUndecided = true
				return false
			}
			valueRefused := !yarnPlainValue(raw) || quotedValue && !yarnQuotedScalar(raw)
			if separated && (badKey || valueRefused) {
				unmodeledLine = number
				return false
			}
			if separated && raw != "" && strings.IndexByte("\"'[{#", raw[0]) < 0 {
				plainOwner = spaces
			}
		}
		if explicitLine > 0 {
			// The line after a Berry `? header` is `:` alone, and the entry's fields follow it.
			if !explicitColon {
				unmodeledLine = explicitLine
				return false
			}
			// The key is read in full once its `:` line is, so a verdict on it is held or decided
			// as a header's on its own line is, and is not left to the end-of-file check for an
			// explicit key with no `:` line.
			keyLine := explicitLine
			explicitLine = 0
			// An explicit `? __metadata` is the same key as `__metadata:`, and replaces it too.
			if yarnQuotedOrPlain(explicitHeader) == "__metadata" {
				if !entryClosed(0, "") {
					return false
				}
				inMetadata, metadataIndent, declared = true, -1, ""
				metadataLine, versionLine = keyLine, 0
				return true
			}
			if !entryClosed(keyLine, yarnHeaderKey(explicitHeader)) {
				return false
			}
			if !budget.recordsSpent {
				current = yarnHeader(explicitHeader, &budget)
			}
			// A tab Yarn's readers disagree on leaves the file undecided whatever its headers hold,
			// so the header and resolution checks apply only without one.
			if tabLine == 0 {
				parses, legacy := yarnHeaderParses(explicitHeader)
				if !parses {
					return hold(keyLine)
				}
				if legacy && legacyLine == 0 {
					legacyLine = keyLine
				}
			}
			return true
		}
		if line[0] != ' ' {
			flush()
			// js-yaml reads spaces and tabs after a key's colon, or after the `?` of an explicit
			// key, as separation, so a header line is read without them.
			unseparated := strings.TrimRight(line, " \t")
			inMetadata = yarnBerryMarkerLine([]byte(line))
			// Yarn reads the file with js-yaml's `json` option, which keeps the last of a repeated
			// key (parseSyml in syml.ts), so a later `__metadata` replaces the version before it,
			// and an empty one leaves none.
			if inMetadata {
				if !entryClosed(0, "") {
					return false
				}
				metadataIndent, declared = -1, ""
				metadataLine, versionLine = number, 0
				return true
			}
			// A tab before the `?`, with or without spaces after it, is read as js-yaml 3 reads it,
			// at indentation 0, and the file is undecided.
			header, explicit := strings.CutPrefix(strings.TrimLeft(line, " \t"), "?")
			if explicit && header != "" && (header[0] == ' ' || header[0] == '\t') {
				header = strings.Trim(header, " \t")
				if !yarnHeaderQuoted(header) {
					unmodeledLine = number
					return false
				}
				if yarnHeaderPadded(header) {
					unmodeledLine = number
					return false
				}
				explicitHeader, explicitLine = header, number
				return true
			}
			// A flow collection or a scalar as a header's or `__metadata`'s value on its line, such
			// as `"a@npm:^1": {version: 1.0.0}` or `"a@npm:^1": x`, is a value js-yaml 3.14.1 reads
			// (readFlowCollection, readBlockMapping) and Berry never writes, which a later repeat
			// of the key replaces, as parseSyml's `json` option keeps the last, so it is not
			// modeled. A tab-led line with a scalar value is refused unless yarnTabUndecided
			// reported its tab, which then decides the warning when a version this table reads was
			// declared before it. Before `__metadata`, which Berry writes first, the scan stops with
			// no version read, so such a line is not modeled.
			// A value on a space-led header's line whose key is one the scan reads is held with the
			// header's mapping. splitKeyRaw has decoded a quoted key, so the header checks take the
			// key as written. The header opens an entry, as a header on its own line does, so a
			// later repeat keeps the place the key first took in Object.keys, which
			// setupResolutions reads in order (Project.ts at @yarnpkg/cli/4.9.2).
			content := strings.TrimLeft(line, " \t")
			if key, raw, separated := splitKeyRaw(content); separated && raw != "" &&
				(line[0] != '\t' || raw[0] == '{' || raw[0] == '[' || tabLine == number) {
				if content[0] == '"' || content[0] == '\'' {
					key = content[:quoteEnd(content)+1]
				}
				if line[0] == '\t' || key == "" || !yarnHeaderQuoted(key) || yarnHeaderPadded(key) ||
					!entryClosed(number, yarnHeaderKey(key)) {
					if unmodeledLine == 0 {
						unmodeledLine = number
					}
					return false
				}
				if !budget.recordsSpent {
					current = yarnHeader(key, &budget)
				}
				return hold(number)
			}
			// A `:` with no key before it is an explicit key's value, which js-yaml 3 and 4 refuse
			// without a `?` line (readBlockMapping at 4.1.0).
			before, found := strings.CutSuffix(unseparated, ":")
			if !found || strings.Trim(before, " \t") == "" || !yarnHeaderQuoted(before) {
				unmodeledLine = number
				return false
			}
			if yarnHeaderPadded(before) {
				unmodeledLine = number
				return false
			}
			if !entryClosed(number, yarnHeaderKey(before)) {
				return false
			}
			if !inMetadata && !budget.recordsSpent {
				current = yarnHeader(before, &budget)
			}
			if tabLine == 0 {
				parses, legacy := yarnHeaderParses(before)
				if !parses {
					return hold(number)
				}
				if legacy && legacyLine == 0 {
					legacyLine = number
				}
			}
			return true
		}
		if inMetadata {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			// A line with no colon is a plain scalar where js-yaml wants a mapping entry, except
			// deeper than the metadata's keys, where it is the value of the key above, and as the
			// first line under `__metadata:`, where it is `__metadata`'s, which a later
			// `__metadata` replaces, both of which js-yaml reads on the next line (readBlockMapping
			// at 3.14.1 and 4.1.0) and Berry never writes there, so they are not modeled.
			_, raw, separated := splitKeyRaw(trimmed)
			if !separated {
				if metadataIndent < 0 && yarnNextLineScalar(trimmed) {
					scalarLine = number
					if trimmed[0] != '"' && trimmed[0] != '\'' {
						plainOwner = previous
					}
					return true
				}
				unmodeledLine = number
				return false
			}
			// Only a version directly under `__metadata`, at the indentation of its first key, is
			// the lockfile's, not one in a mapping nested below it.
			if metadataIndent < 0 {
				metadataIndent = indent
			}
			key, value, _ := splitKeyValue(trimmed)
			// Project.ts writes `version` once, plain, at the section's column, through
			// stringifySyml (@yarnpkg/cli/4.9.2), and parseSyml keeps the last of a repeated key
			// whatever its spelling, so a quoted or escaped `version`, or a second one under
			// one `__metadata`, is not modeled rather than read as the last.
			if key == "version" && indent == metadataIndent &&
				(versionLine > 0 || !strings.HasPrefix(trimmed, "version")) {
				unmodeledLine = number
				return false
			}
			if key == "version" && indent == metadataIndent {
				// A version with no value on its line is null or on the lines below, which Berry
				// never writes, so it is not modeled.
				if strings.Trim(raw, " \t") == "" {
					unmodeledLine = number
					return false
				}
				declared, versionLine = value, number
			}
			return true
		}
		// Past the record cap current is nil, and each entry's lines are still checked as before
		// it, so a file with a form the scan does not read is unmodeled there too, but nothing is
		// kept.
		// A Berry entry's fields are at the first level under its header, and its dependencies at
		// the level under `dependencies:`. A line nested under a dependency is its range on the
		// next line, or a mapping, which js-yaml reads and Berry never writes, so it is not modeled.
		nested := spaces >= 4
		if levelled && len(levels) > 1 {
			nested = spaces > levels[1]
			if inDependencies && len(levels) > 3 {
				unmodeledLine = number
				return false
			}
		}
		if nested {
			// Under any other field, such as `peerDependencies`, `peerDependenciesMeta`,
			// `dependenciesMeta` or `bin`, stringifySyml writes only nested block mapping lines,
			// `key: value` or `key:` (syml.ts at @yarnpkg/cli/4.9.2). A line with no separator, a
			// plain or quoted scalar, a sequence item or a key's value on the next line, is a form
			// the scan does not read. js-yaml 3.14.1 and 4.1.0 refuse a scalar line beside a
			// mapping entry ("a colon is missed" or "bad indentation of a mapping entry" in
			// readBlockMapping), and read a sequence or a key's value on the next line, such as
			// `bin:` and then `- a`, as the field's value, and the scan does not track which nested
			// node a line continues, so each is not modeled.
			if !inDependencies {
				if _, _, separated := splitKeyRaw(trimmed); !separated {
					unmodeledLine = number
					return false
				}
				return true
			}
			dependencyLines++
			_, _, separated := splitKeyRaw(trimmed)
			// js-yaml reads a first line with no colon as a plain scalar value of
			// `dependencies`, which Yarn's Manifest.load skips as not a mapping, and plainOwner
			// takes any deeper line after it. A first line that is one quoted scalar that
			// closes, up to a comment, is that value too, and js-yaml refuses any line after it.
			quoted := yarnQuotedScalar(trimmed)
			if dependencyLines == 1 && !separated && (quoted || !yarnIndicator(trimmed)) {
				scalarDependencies = true
				if current != nil {
					current.dependencies, current.moreDependencies = current.dependencies[:0], false
				}
				if !quoted {
					plainOwner = previous
				}
			}
			if scalarDependencies {
				if separated || dependencyLines > 1 {
					unmodeledLine = number
					return false
				}
				return true
			}
			// js-yaml refuses a quoted key or value that does not close, as for an entry's fields.
			if !yarnDependencyQuoted(trimmed) {
				unmodeledLine = number
				return false
			}
			// parseSyml reads with js-yaml's FAILSAFE_SCHEMA, so a range with no value on its line
			// is null and a flow collection is an array or a mapping, and Manifest.load skips a
			// range that is no string (Manifest.ts at @yarnpkg/cli/4.9.2). stringifySyml writes
			// each range as a string on its line, so such a value is not modeled rather than read
			// as a declaration.
			if _, rawRange, _ := splitKeyRaw(trimmed); rawRange == "" ||
				rawRange[0] == '[' || rawRange[0] == '{' {
				return hold(number)
			}
			if budget.namesSpent || current == nil {
				return true
			}
			if len(current.dependencies) < maxRecordsPerFile {
				name, spec, _ := splitKeyValue(trimmed)
				current.dependencies = append(current.dependencies, yarnDescriptor(name, spec))
			} else {
				current.moreDependencies = true
			}
			return true
		}
		inDependencies = false
		// Berry writes `key: value`, and js-yaml reads spaces and tabs before and after the colon
		// as separation. A field line with no colon, such as `version<tab>1.0.0`, is a plain
		// scalar where js-yaml wants a mapping entry, which both versions refuse.
		// A scalar as the first line under a header is the header's value, which a later repeat
		// of the header replaces, so Yarn can read the file, and it is not modeled.
		key, value, separated := splitKeyRaw(trimmed)
		if !separated {
			if pushed && yarnNextLineScalar(trimmed) {
				scalarLine, scalarInEntry = number, true
				if trimmed[0] != '"' && trimmed[0] != '\'' {
					plainOwner = previous
				}
				return true
			}
			unmodeledLine = number
			return false
		}
		// A field the scan reads with no value on its line is null, or has its value on the lines
		// below, which js-yaml reads as the field's (readBlockMapping at 3.14.1 and 4.1.0) and
		// the scan would skip as nested. Berry writes each on the key's line, so neither is
		// modeled, and no entry is left out with no count. A flow collection as such a value, or
		// as `linkType`'s, or no `linkType` value, is a value setupResolutions in Project.ts at
		// @yarnpkg/cli/4.9.2 throws for (parseLocator matches a string, `linkType.toUpperCase()`,
		// `checksum.includes`) or reads as no string, which Berry never writes, so it is not
		// modeled either.
		fieldValue := strings.Trim(value, " \t")
		if (yarnBerryValueFields[key] || key == "linkType") && (fieldValue == "" ||
			fieldValue[0] == '[' || fieldValue[0] == '{') {
			return hold(number)
		}
		// A quoted value must close where the line ends, as js-yaml refuses a quote that does
		// not close.
		if yarnEntryFields[key] && !yarnValueQuoted(value) {
			unmodeledLine = number
			return false
		}
		// setupResolutions passes each entry's resolution to parseLocator, which throws for one
		// outside its pattern, so one outside yarnDescriptorForm is not modeled, past the record
		// cap too.
		if key == "resolution" {
			if tabLine == 0 && !yarnDescriptorForm(unquote(value)) {
				return hold(number)
			}
			resolved = true
		}
		rawValue := value
		if current == nil && key != "dependencies" {
			return true
		}
		value = unquote(value)
		switch key {
		case "version":
			current.version = value
		case "resolved":
			current.resolved = value
		case "resolution":
			current.resolution = value
		case "checksum":
			current.checksum = true
		case "dependencies":
			// js-yaml with `json: true`, which Berry's parseSyml uses, keeps the last value of a
			// repeated key, so a later `dependencies` map replaces an earlier one.
			inDependencies, dependencyLines, scalarDependencies = true, 0, false
			if current != nil {
				current.dependencies, current.moreDependencies = current.dependencies[:0], false
			}
			// stringifySyml writes a non-empty map as a block, so a value on the key's line, such
			// as the flow mapping `{a: "npm:1.0.0"}`, which parseSyml reads as the map, is not one
			// this scan reads, and an empty `{}` is an empty map.
			switch strings.Trim(rawValue, " \t") {
			case "":
			case "{}":
				inDependencies = false
			default:
				inDependencies = false
				return hold(number)
			}
		}
		return true
	})
	flush()
	if malformedLine == 0 && unmodeledLine == 0 && scalarLine > 0 && (!scalarInEntry || !hold(scalarLine)) {
		unmodeledLine = scalarLine
	}
	if malformedLine == 0 && unmodeledLine == 0 && endedLine > 0 {
		unmodeledLine = endedLine
	}
	// The verdicts held with their mappings judge entries by the layout of a version this table
	// reads, so a version it does not read decides the warning instead, as in pnpm-lock.yaml.
	versionUnsupported := validLockfileVersion(declared) && !yarnBerryVersions[declared]
	if malformedLine == 0 && unmodeledLine == 0 && !explicitUndecided && explicitLine == 0 {
		entryClosed(0, "")
		// The first verdict on a mapping that no later mapping replaced decides the line.
		for _, line := range refused {
			if !versionUnsupported && (unmodeledLine == 0 || line < unmodeledLine) {
				unmodeledLine = line
			}
		}
	}
	// A form the scan stops at inside a mapping that holds an earlier verdict is reported at the
	// earlier line.
	if unmodeledLine > 0 && mappingVerdict > 0 && mappingVerdict < unmodeledLine {
		unmodeledLine = mappingVerdict
	}
	if explicitLine > 0 && malformedLine == 0 && !explicitUndecided {
		explicitUndecided = true
		if tabLine == 0 || explicitLine < tabLine {
			tabLine = explicitLine
		}
	}
	if explicitUndecided {
		return parseResult{Undecided: true, ErrorLine: tabLine}
	}
	if malformedLine > 0 {
		return parseResult{Malformed: true, ErrorLine: malformedLine}
	}
	if unmodeledLine > 0 {
		// A tab Yarn's readers read differently before or on the unmodeled form's line, in a
		// file that declared a version this table reads, is still the first finding and decides
		// the warning.
		if tabLine > 0 && tabLine <= unmodeledLine && yarnBerryVersions[declared] {
			return parseResult{Undecided: true, ErrorLine: tabLine}
		}
		return parseResult{FormUnmodeled: true, ErrorLine: unmodeledLine}
	}
	entries = yarnLastEntries(entries)
	// Berry reads `__metadata.version` without checking it, and an empty or null `__metadata`
	// without reading the entries (setupResolutions in Project.ts at @yarnpkg/cli/4.9.2), so a
	// version that is missing, a flow collection or no lockfile version is not modeled.
	switch {
	case !validLockfileVersion(declared):
		line := versionLine
		if line == 0 {
			line = metadataLine
		}
		return parseResult{FormUnmodeled: true, ErrorLine: line}
	case !yarnBerryVersions[declared]:
		return parseResult{Unsupported: true}
	case legacyLine > 0 && !yarnBareRangeVersions[declared]:
		if tabLine > 0 && tabLine <= legacyLine {
			return parseResult{Undecided: true, ErrorLine: tabLine}
		}
		return parseResult{FormUnmodeled: true, ErrorLine: legacyLine}
	}
	// A file that declares a version this table does not read says so whatever tab it has, and
	// only then is a tab Yarn's readers disagree on reported.
	if tabLine > 0 {
		return parseResult{Undecided: true, ErrorLine: tabLine}
	}
	result := yarnBerryResult(declared, entries, budget.recordsSpent)
	budget.mark(&result)
	result.CommentLines = comments
	return result
}

// yarnTabUndecided reports whether a Berry yarn.lock line has a tab that Yarn's readers do not
// read the same way, so which packages Yarn reads from the file cannot be established.
//
// Berry reads the file with js-yaml (parseSyml in syml.ts). js-yaml 4, which Yarn 4.19.0 declares
// (`^4.3.0`), refuses a tab in the indentation of a line with content ("tab characters must not
// be used in indentation", readBlockMapping in loader.js at 4.1.0), and the whole file with it.
// js-yaml 3, which Yarn 2.x to 4.0 declare (`^3.10.0`), has no such check: it counts only the
// spaces before the tab as indentation, so the line can close the entry above it and start a key
// that replaces any entry with the same header. So such a tab leaves every row undecided. That
// includes a tab-led `header: value` line, which js-yaml 3 reads as a top-level key with a scalar
// value that a later repeat of the header replaces, as parseSyml's `json` option keeps the last.
// Any other line that starts with a tab and has no colon at its end is not reported here, because
// the scanner reads it as not modeled, and both js-yaml versions refuse it too: 4 by the tab, and
// 3 by reading a scalar where the root mapping wants a key, or a top-level key that is no
// descriptor, which setupResolutions in Project.ts refuses (parseDescriptor). A tab on a blank or
// comment line, or after the indentation, is separation in both versions, and is read as they
// read it.
func yarnTabUndecided(line string) bool {
	content := strings.TrimLeft(line, " \t")
	// js-yaml 3 reads a tab-led `? header` line at indentation 0, as a long header, and js-yaml 4
	// refuses it.
	explicitKey := strings.HasPrefix(content, "? ") || strings.HasPrefix(content, "?\t")
	// Only a key with a `@` after its first character, such as `a@npm:^1` or `@scope/a@npm:^1`, can
	// be a header Yarn reads, as parseDescriptor in setupResolutions refuses any other, such as
	// `version`, and setupResolutions skips `__metadata` (Project.ts at @yarnpkg/cli/4.9.2), which a
	// later `__metadata` replaces.
	key, _, keyed := splitKeyRaw(content)
	header := keyed && (key == "__metadata" || strings.LastIndexByte(key, '@') > 0)
	if line[0] == '\t' && content != "" && content[0] != '#' && !explicitKey && !header &&
		!strings.HasSuffix(strings.TrimRight(content, " \t"), ":") {
		return false
	}
	indentation := line[:len(line)-len(content)]
	return content != "" && content[0] != '#' && strings.IndexByte(indentation, '\t') >= 0
}

// yarnTabRefused reports whether a Berry content line has a tab in its indentation after spaces
// that place it between two open mappings' levels. js-yaml 4 refuses any such tab. js-yaml 3
// (loader.js at 3.14.1) counts only the spaces before it as the line's indentation, which closes
// each mapping deeper than it and then matches none of the open ones, so it refuses the line too
// ("bad indentation of a mapping entry"), and every reader refuses the file, which the scan reads
// as not modeled rather than undecided. A line deeper than every open mapping can continue the plain value above
// it, and is left undecided. The caller applies it only with no indentation tab before the line.
// After a key that opens a mapping, js-yaml 3 starts the mapping only on a line whose spaces are
// deeper than the key's (composeNode), so a line between two open levels is refused there too,
// and ` <tab>version: 1.0.0` after a header, deeper than the root, is left undecided.
func yarnTabRefused(line string, levels []int) bool {
	content := strings.TrimLeft(line, " \t")
	if content == "" || content[0] == '#' {
		return false
	}
	tab := strings.IndexByte(line[:len(line)-len(content)], '\t')
	return tab > 0 && tab < levels[len(levels)-1] && !slices.Contains(levels, tab)
}

// yarnHeaderPadded reports whether a header that is one quoted scalar decodes to a key with a space
// or a tab at its start, which no package name has, so Yarn never writes one and it is not
// modeled. One at its end is read: a range package.json ends with a space, as in
// `"sass-loader": "10.2.0 "`, is kept as written, and stringifySyml quotes the key
// (stringifyString in syml.ts at @yarnpkg/cli/3.8.7 and 4.19.0).
func yarnHeaderPadded(header string) bool {
	item, rest := cutFlowItem(header)
	if rest != "" || !strings.HasPrefix(item, `"`) && !strings.HasPrefix(item, "'") {
		return false
	}
	key := unquote(item)
	return key != strings.TrimLeft(key, " \t")
}

// yarnHeader reads a Berry entry's header, such as
// `"lodash@npm:^4.17.21, my-lodash@npm:lodash@^4.17.21"`, which stringifySyml quotes as one JSON
// string when it needs quotes, so a quoted header is decoded before it is split, as a
// dependency's range is decoded. js-yaml decodes a single-quoted header to the same key, so one is
// decoded too. The first descriptor names the entry: an alias, `alias@npm:real@^1.0.0`, names the
// package it resolves to. Every descriptor is kept, because a workspace's declaration is one of
// them, the alias included. Each is kept with the workspace its `::locator=` parameter names, as
// splitLocator reads it. A header whose first descriptor has no name yields an entry with none,
// which is dropped and counted when it closes. Each descriptor kept is a declared name, and
// descriptors past the budget are not kept, although the first still names the entry.
func yarnHeader(header string, budget *recordBudget) *yarnEntry {
	entry := &yarnEntry{}
	header = yarnHeaderText(header)
	entry.keys = []string{header}
	for index := 0; header != ""; index++ {
		// Berry's setupResolutions splits a key at each comma with any spaces around it
		// (MULTIPLE_KEYS_REGEXP in Project.ts), so `a@npm:1.0.0,b@npm:1.0.0` is two.
		descriptor, padding := header, ""
		header = ""
		if separator := yarnKeySeparatorRe.FindStringIndex(descriptor); separator != nil {
			text := descriptor[separator[0]:separator[1]]
			padding = text[:strings.IndexByte(text, ',')]
			descriptor, header = descriptor[:separator[0]], descriptor[separator[1]:]
		}
		name, spec, ok := splitDescriptor(descriptor)
		if ok && index == 0 {
			entry.name, entry.spec = realName(name, spec), spec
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
		// Yarn joins the descriptors with `, `, so spaces before a comma are the end of a range
		// as a workspace declares it, which Yarn drops when it reads the key back. Both are kept.
		if padding != "" && workspace == "" && budget.name() {
			entry.descriptors = append(entry.descriptors,
				yarnDeclaration{descriptor: yarnDescriptor(name, base+padding)})
		}
	}
	return entry
}

// yarnKeySeparatorRe is Berry's MULTIPLE_KEYS_REGEXP, which separates the descriptors of a key.
var yarnKeySeparatorRe = regexp.MustCompile(` *, *`)

// yarnHeaderParses reports whether every part of a Berry header, decoded as js-yaml decodes the
// key and split at MULTIPLE_KEYS_REGEXP as setupResolutions in Project.ts at @yarnpkg/cli/4.9.2
// splits it, empty parts included, is read by yarnHeaderPartForm. setupResolutions passes
// each part to parseDescriptor, which throws for one its pattern does not match or whose range
// is `unknown`, and the whole install stops, so a header with another part is not modeled.
// legacy reports a part with a bare range, which only `__metadata` versions 3 to 6 hold.
func yarnHeaderParses(header string) (parses, legacy bool) {
	if item, rest := cutFlowItem(header); rest == "" && (strings.HasPrefix(item, `"`) ||
		strings.HasPrefix(item, "'")) {
		header = unquote(item)
	} else {
		header = strings.Trim(header, " \t")
	}
	// Splitting at each comma and trimming the spaces beside it gives the parts String.split
	// gives at ` *, *`, without allocating a slice of them.
	for first := true; ; first = false {
		part, rest, more := strings.Cut(header, ",")
		if !first {
			part = strings.TrimLeft(part, " ")
		}
		if more {
			part = strings.TrimRight(part, " ")
		}
		read, bare := yarnHeaderPartForm(part)
		if !read {
			return false, false
		}
		legacy = legacy || bare
		if !more {
			return true, legacy
		}
		header = rest
	}
}

// yarnDescriptorForm reports whether text is a descriptor or locator in the one form the table
// reads: `name@range` or `@scope/name@range`, a scope with no `@` or `/`, a name with neither, and
// a range that is not `unknown` and starts with a protocol (yarnRangeProtocol), with no line
// terminator anywhere. parseDescriptor and parseLocator in structUtils.ts at @yarnpkg/cli/4.9.2
// match `^(?:@([^/]+?)\/)?([^@/]+?)(?:@(.+))$` (DESCRIPTOR_REGEX_STRICT and LOCATOR_REGEX_STRICT,
// and the loose pattern, whose range is optional, matches every such text the same way), whose `.`
// stops at a LF, a CR, a U+2028 and a U+2029, and throw for a range of `unknown`, so text in this
// form is one they split as the table does, and any other is one they may throw for or split
// differently. Every `resolution` is in this form, as stringifyLocator writes the locator a
// resolver returned, which always has its protocol.
func yarnDescriptorForm(text string) bool {
	reference, ok := yarnDescriptorRange(text)
	return ok && yarnRangeProtocol(reference)
}

// yarnDescriptorRange returns the range of text in yarnDescriptorForm's form, the protocol
// aside, and whether text is in it.
func yarnDescriptorRange(text string) (string, bool) {
	if strings.ContainsAny(text, "\n\r\u2028\u2029") {
		return "", false
	}
	if strings.HasPrefix(text, "@") {
		slash := strings.IndexByte(text, '/')
		if slash < 2 || strings.IndexByte(text[1:slash], '@') >= 0 {
			return "", false
		}
		text = text[slash+1:]
	}
	at := strings.IndexByte(text, '@')
	if at < 1 || strings.IndexByte(text[:at], '/') >= 0 {
		return "", false
	}
	reference := text[at+1:]
	return reference, reference != "unknown"
}

// yarnHeaderPartForm reports whether a header part is read: in yarnDescriptorRange's form with a
// range that has a protocol, is a GitHub shorthand (yarnGitHubShorthand), or is bare
// (yarnBareRange). legacy reports a bare range. Yarn binds a descriptor before it stores it as a
// header part (resolveEverything in Project.ts): GitResolver.bindDescriptor returns a shorthand
// as written at @yarnpkg/cli/2.4.3, 3.8.7 and 4.9.2, so every major writes it. Yarn 2 and 3 also
// store some semver ranges unbound, such as the descriptor a `patch:` range wraps or one a
// workspace resolves, as in `resolve@^1.1.6` (yarn.lock at @yarnpkg/cli/2.4.3, version 4) and
// `@lumino/algorithm@^2.0.5` (jupyterlab/lumino, version 6), and Yarn 4 reads a part of a
// version 6 or older file through normalizeDependency, which adds `npm:` to a semver range or
// tag, because "Yarn pre-v4 used to generate descriptors that were sometimes missing the `npm:`
// protocol" (setupResolutions at @yarnpkg/cli/4.9.2). Yarn 4 normalizes each descriptor before it
// stores it, so a version 7 or later file never holds a bare range.
func yarnHeaderPartForm(text string) (read, legacy bool) {
	reference, ok := yarnDescriptorRange(text)
	switch {
	case !ok:
		return false, false
	case yarnRangeProtocol(reference) || yarnGitHubShorthand(reference):
		return true, false
	case yarnBareRange(reference):
		return true, true
	}
	return false, false
}

// yarnGitHubShorthand reports whether a range is `owner/repo`, with an optional `.git` and
// `#treeish`, as gitPatterns in plugin-git's gitUtils.ts reads one with no `github:` or
// `https://github.com/` prefix at @yarnpkg/cli/2.4.3, 3.8.7 and 4.9.2:
// `(?!\.{1,2}\/)([a-zA-Z._0-9-]+)\/(?!\.{1,2}(?:#|$))([a-zA-Z._0-9-]+?)(?:\.git)?(?:#.*)?$`, an
// owner and a repository from that alphabet, neither `.` nor `..`.
func yarnGitHubShorthand(reference string) bool {
	path, _, _ := strings.Cut(reference, "#")
	owner, repository, found := strings.Cut(path, "/")
	return found && yarnGitHubName(owner) && yarnGitHubName(repository)
}

// yarnGitHubName reports whether text is an owner or repository name gitPatterns reads.
func yarnGitHubName(text string) bool {
	if text == "" || text == "." || text == ".." {
		return false
	}
	for index := range len(text) {
		char := text[index]
		if !asciiLetter(char) && !asciiDigit(char) && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

// yarnBareRange reports whether a range has no protocol and only the characters of a node-semver
// range or a tag (TAG_REGEXP, `^(?!v)[a-z0-9._-]+$/i` at @yarnpkg/cli/3.8.7 and 4.9.2, without
// `_` at 2.4.3, and Yarn 4 reads a version 6 or older file with its own): letters, digits, `.`,
// `_`, `-`, `+`, `*`, `^`, `~`, `<`, `>`, `=`, `|` and spaces, such as `^1.0.0`, `>=3 < 6`,
// `latest` or `next_1`. normalizeDependency
// adds `npm:` to one that is a valid range or a tag and leaves any other as written, and the
// descriptor match, which removes a leading `npm:` on both sides, compares both alike.
func yarnBareRange(reference string) bool {
	if reference == "" {
		return false
	}
	for index := range len(reference) {
		char := reference[index]
		if !asciiLetter(char) && !asciiDigit(char) && strings.IndexByte("._-+*^~<>=| ", char) < 0 {
			return false
		}
	}
	return true
}

// yarnRangeProtocol reports whether a Berry range starts with a protocol as the first group of
// RANGE_REGEX, `^([^#:]*:)?`, reads one (parseRange in structUtils.ts at @yarnpkg/cli/4.9.2), and
// that protocol is not empty: text before the first `#` or `:` that ends at a `:`. Yarn Berry writes
// every resolution and install-state locator with its protocol, such as `npm:`, `patch:`,
// `workspace:` or `https:`, and parseRange gives a range with none, such as `#./a.patch` or
// `a@npm%3A1.0.0#./a.patch`, a null protocol, so parseSpec in patchUtils.ts, which requires
// `patch:`, throws for it as a patch, and a locator without one is not read.
func yarnRangeProtocol(reference string) bool {
	end := strings.IndexAny(reference, "#:")
	return end > 0 && reference[end] == ':'
}

// maxYarnClassicKeys bounds the Classic descriptors kept as keys, four times maxRecordsPerFile,
// because a monorepo's header can list a range for each of its 81 workspaces. Past it the result's
// KeyLimit is set, and an entry whose descriptors were not all kept is never dropped.
const maxYarnClassicKeys = 4 * maxRecordsPerFile

// yarnEntryFields are the fields of an entry the scanner reads a value from.
var yarnEntryFields = map[string]bool{"version": true, "resolved": true, "integrity": true,
	"resolution": true, "checksum": true, "name": true}

// yarnBerryValueFields are the fields of a Berry entry whose value the scanner reads.
var yarnBerryValueFields = map[string]bool{"version": true, "resolved": true, "resolution": true,
	"checksum": true}

// yarnValueQuoted reports whether a field's value is unquoted or one quoted scalar that closes at
// its end. The spaces before it are not part of it, as unquote removes them and js-yaml skips
// them.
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
	// A line with no colon is a plain scalar where js-yaml wants a mapping entry, which both
	// versions refuse.
	return ok && yarnValueQuoted(value)
}

// yarnPlainValue reports whether js-yaml reads a Berry value as one scalar on its line: a quoted
// value is checked elsewhere, and a plain one, whose comment is cut off already, must not end
// with a colon or have
// a colon followed by a space or a tab, which js-yaml reads as a mapping it refuses there.
func yarnPlainValue(raw string) bool {
	if raw == "" || raw[0] == '"' || raw[0] == '\'' {
		return true
	}
	// A flow collection is not a plain value. js-yaml reads one that does not close on its line
	// across lines, which this scanner does not follow, so that one is refused.
	if raw[0] == '[' || raw[0] == '{' {
		return yamlFlowCloses(raw)
	}
	// A plain value that starts with another indicator, which readPlainScalar refuses, or a
	// block scalar, which this scanner does not follow, is refused. An anchor, an alias or a tag
	// has made the line unmodeled before this check.
	if yarnIndicator(raw) {
		return false
	}
	raw = strings.TrimRight(raw, " \t")
	return !strings.HasSuffix(raw, ":") && !strings.Contains(raw, ": ") &&
		!strings.Contains(raw, ":\t")
}

// yarnNextLineScalar reports whether a Berry line with no separator is a scalar js-yaml 3.14.1
// reads as the value of the key above it: a quoted one, which the line scan has checked closes,
// or a plain one that starts with no indicator readPlainScalar refuses.
func yarnNextLineScalar(trimmed string) bool {
	return trimmed[0] == '"' || trimmed[0] == '\'' || !yarnIndicator(trimmed)
}

// yarnQuotedScalar reports whether a line is one quoted scalar that closes on it, followed by
// nothing but spaces and tabs or by a comment, which js-yaml 3.14.1 and 4.1.0 read right after the
// closing quote too (skipSeparationSpace in loader.js), as js-yaml reads it: `\` escapes
// the next character in double quotes, which must be an escape YAML defines, and a doubled single
// quote is one in single quotes.
func yarnQuotedScalar(line string) bool {
	if line == "" || (line[0] != '"' && line[0] != '\'') {
		return false
	}
	quote, end := line[0], -1
	for index := 1; index < len(line) && end < 0; index++ {
		switch {
		case quote == '"' && line[index] == '\\':
			length, valid := yamlEscapeLength(line[index+1:])
			if !valid {
				return false
			}
			index += length
		case line[index] == quote && quote == '\'' && index+1 < len(line) && line[index+1] == '\'':
			index++
		case line[index] == quote:
			end = index
		}
	}
	if end < 0 {
		return false
	}
	// A comment after it is cut off before this check, so text left after it is refused.
	return strings.Trim(line[end+1:], " \t") == ""
}

// yamlEscapeLength returns how many bytes after a backslash in a double-quoted YAML scalar its
// escape takes, and whether js-yaml reads it (simpleEscapeSequence and the hexadecimal lengths in
// loader.js at 3.14.1 and 4.1.0): one of `0abtnvfre "/\N_LP`, a tab, or `x`, `u` or `U` followed
// by 2, 4 or 8 hexadecimal digits.
func yamlEscapeLength(rest string) (int, bool) {
	if rest == "" {
		return 0, false
	}
	digits := 0
	switch rest[0] {
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return 1, strings.IndexByte("0abt\tnvfre \"/\\N_LP", rest[0]) >= 0
	}
	if len(rest) < 1+digits {
		return 0, false
	}
	for _, character := range []byte(rest[1 : 1+digits]) {
		if strings.IndexByte("0123456789abcdefABCDEF", character) < 0 {
			return 0, false
		}
	}
	return 1 + digits, true
}

// yarnIndicator reports whether a YAML plain scalar cannot start as text does, which js-yaml reads
// as a quote, a flow collection, a sequence or another indicator instead. `-`, `?` and `:` are one
// only before a space, a tab or the text's end (readPlainScalar in loader.js at 3.14.1 and 4.1.0).
func yarnIndicator(text string) bool {
	if strings.IndexByte("-?:", text[0]) >= 0 {
		return len(text) == 1 || text[1] == ' ' || text[1] == '\t'
	}
	return strings.IndexByte(",[]{}#&*!|>'\"%@`", text[0]) >= 0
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

// yarnHeaderText returns a Berry header as js-yaml reads the key: a header that is one quoted
// scalar decoded, and a plain one trimmed of spaces and tabs at its ends only, as js-yaml trims
// a plain key (readPlainScalar). Berry passes each part to parseDescriptor as it is, so a tab or
// a quote inside a plain header, as in `a@npm:^1\t, b@npm:^1` or `a@npm:^1'`, is part of its
// descriptor.
func yarnHeaderText(header string) string {
	if item, rest := cutFlowItem(header); rest == "" && (strings.HasPrefix(item, `"`) ||
		strings.HasPrefix(item, "'")) {
		return unquote(item)
	}
	return strings.Trim(header, " \t")
}

// yarnHeaderKey returns the key a Berry header is to js-yaml, as yarnHeader keys an entry, so two
// spellings of one header, quoted and plain, are one key, and a quoted one that ends with a space
// is another key than the one without it.
func yarnHeaderKey(header string) string {
	return yarnHeaderText(header)
}

// yarnHeaderQuoted reports whether a header that starts with a quote is one quoted scalar that
// closes at its end, with only escapes js-yaml reads. A header that does not start with a quote
// is a plain scalar, in which js-yaml reads quotes and backslashes as text (readPlainScalar in
// loader.js at 3.14.1), so `a@npm:^1, "b@npm:^1` is one plain key, which Berry splits at its
// commas. js-yaml refuses a quoted key followed by more text, as in `"a", "b":`, because it reads
// the quoted scalar as the key and wants a `:` after it.
func yarnHeaderQuoted(header string) bool {
	header = strings.Trim(header, " \t")
	if header == "" || (header[0] != '"' && header[0] != '\'') {
		return true
	}
	return quoteEnd(header) == len(header)-1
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

// classicRealName resolves a Classic alias to its package. Yarn 1 reads an alias as `npm:` or
// `yarn:`, a name and an optional range, which is `latest` when left out (RegistryResolver in
// exotics/registry-resolver.js at v1.22.22), and keys the entry by the range as package.json
// writes it, so `react@npm:@preact/compat` names @preact/compat and `node-sass@yarn:sass` sass.
func classicRealName(name, spec string) string {
	target, found := classicAlias(spec)
	if !found || target == "" {
		return name
	}
	if real, _, ranged := splitDescriptor(target); ranged {
		return real
	}
	return target
}

// classicAlias returns what follows the prefix of an alias's range, and whether spec is one.
func classicAlias(spec string) (string, bool) {
	if target, found := strings.CutPrefix(spec, "npm:"); found {
		return target, true
	}
	return strings.CutPrefix(spec, "yarn:")
}

// classicName returns the name of the package a Classic entry resolves to. When one package is
// asked for by its own name and under an alias, findVersionOnRegistry sets the shared manifest's
// name to the alias (`data.name = name` in package-request.js), and Yarn 1.0 to 1.22.21 give both
// one entry and write the alias as its `name` (getLockfile and implodeEntry in lockfile/index.js at
// v1.22.21; 1.22.22 writes one entry for each name), such as `name string-width-cjs` under
// `"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0:`. A range of a name also reuses the
// version an alias of that name resolved to (getHighestRangeVersionMatch in package-resolver.js,
// which finds versions by the name asked for), or is replaced by one in `resolutions`, and shares
// its entry with no `name`, such as `rollup@^4.13.0, "rollup@npm:@rollup/wasm-node":`, while an
// alias never reuses the version of a range. So a name that one of the entry's descriptors has as
// its alias is the package that descriptor names.
func classicName(entry *yarnEntry) string {
	name := entry.packageName
	if name == "" {
		name = entry.name
		if _, alias := classicAlias(entry.spec); alias {
			return name
		}
	}
	for _, key := range entry.keys {
		if alias, spec, ok := splitDescriptor(key); ok && alias == name {
			if real := classicRealName(alias, spec); real != alias {
				return real
			}
		}
	}
	return name
}

// yarnClassicResult lists the entries of a Classic lockfile. Classic records no depType and no
// direct dependencies, so neither is reported. An entry's `name` field, which Classic writes when
// the package's own name is not the one its descriptor names, as for a tarball or git dependency
// declared under another name, is its name, except where it is an alias (classicName). An entry
// with no `resolved` is fetched from where its header's range says: local for a `file:`, `link:` or `portal:` range, and remote otherwise.
// An http or https `resolved` location that Classic clones as a git repository is git, and its
// commit fragment keeps two commits apart. An entry from a source other than a registry records its
// package.json's version, and one that is not a semantic version is skipped without a count.
func yarnClassicResult(entries []*yarnEntry) parseResult {
	gathered := newCollector("1")
	for _, entry := range entries {
		if classicNonRegistry(entry) && !versionRe.MatchString(entry.version) {
			continue
		}
		name := classicName(entry)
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
		// A location Node's url.parse may read otherwise than as written may be git or remote.
		git, decided := classicGitURL(entry.resolved)
		if !decided {
			gathered.drop()
			continue
		}
		if git {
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

// classicGitPatternRe is isVersion's two `https?:` GIT_PATTERN_MATCHERS, `/^https?:.+\.git$/` and
// `/^https?:.+\.git#.+/`, tested against the whole location as Yarn tests the pattern, with
// JavaScript's `.`, which matches no line terminator.
var classicGitPatternRe = regexp.MustCompile(
	`^https?:[^\n\r\x{2028}\x{2029}]+\.git(?:$|#[^\n\r\x{2028}\x{2029}])`)

// classicAuthorityRe is the authority of an http or https location in the characters on which
// Node's url.parse and a plain reading agree: an optional user name and password, a DNS name or
// IPv4 address, and an optional port.
var classicAuthorityRe = regexp.MustCompile(
	`^(?:[A-Za-z0-9._~-]*(?::[A-Za-z0-9._~-]*)?@)?([A-Za-z0-9.-]+)(?::[0-9]*)?$`)

// classicGitURL reports whether an http or https location is a git repository by the rule Yarn
// Classic's GitResolver.isVersion applies (git-resolver.js in yarnpkg/yarn at v1.22.22), which
// writes such a repository's `resolved` as the URL and `#<commit>`: the location matches one of
// its `https?:` patterns, a lowercase scheme and `.git` at the end or before a non-empty
// fragment, or Node's url.parse gives it a host in classicGitHosts and a path of exactly two
// segments. A `git:`, `git+` or `ssh:` location, which isVersion also takes, is git by its scheme
// already. url.parse leaves percent escapes in the path as written and keeps the query in it, so
// the segments are counted in the text before the fragment, as written. decided is false where
// url.parse may read the location otherwise than as written: white space or a control character
// at either end, which it trims, a backslash before the query or fragment, which it reads as `/`,
// and an authority with any other character, which can move its host's end or throw.
func classicGitURL(location string) (git, decided bool) {
	trimmed := strings.TrimFunc(location, func(char rune) bool {
		return char < 33 || char == 0xa0 || char == 0xfeff
	})
	scheme, rest, _ := strings.Cut(trimmed, ":")
	if scheme = strings.ToLower(scheme); scheme != "http" && scheme != "https" {
		return false, true
	}
	if classicGitPatternRe.MatchString(location) {
		return true, true
	}
	if trimmed != location {
		return false, false
	}
	if end := strings.IndexAny(rest, "?#"); strings.Contains(rest[:max(end, 0)], `\`) ||
		end < 0 && strings.Contains(rest, `\`) {
		return false, false
	}
	// https is one of url.parse's slashed protocols, so with no `//` there is no host.
	rest, slashed := strings.CutPrefix(rest, "//")
	if !slashed {
		return false, true
	}
	beforeFragment, _, _ := strings.Cut(rest, "#")
	authorityEnd := strings.IndexAny(beforeFragment, "/?")
	if authorityEnd < 0 {
		authorityEnd = len(beforeFragment)
	}
	match := classicAuthorityRe.FindStringSubmatch(beforeFragment[:authorityEnd])
	if match == nil {
		return false, false
	}
	if !classicGitHosts[strings.ToLower(match[1])] {
		return false, true
	}
	segments := 0
	for _, segment := range strings.Split(beforeFragment[authorityEnd:], "/") {
		if segment != "" {
			segments++
		}
	}
	return segments == 2, true
}

// classicNonRegistry reports whether a Classic entry comes from a source other than a registry:
// its resolved location has a scheme other than http and https, or its range names a protocol
// other than an alias's (classicAlias), such as `file:`, `git+https:` or `https:`, or has a slash, as a path or
// an `owner/repo` shorthand does and a registry range or tag never does.
func classicNonRegistry(entry *yarnEntry) bool {
	if nonRegistry(entry.resolved) {
		return true
	}
	if _, alias := classicAlias(entry.spec); alias {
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
// `patch:` locator is its own patched entry, apart from another patch of the same version, with
// the kind and host of the locator it patches. An entry from a
// source other than a registry, a patch of one included, records its package.json's version, and
// one that is not a semantic version is skipped without a count. cut is set when the record cap
// stopped the read of headers, so a later entry under a kept header, which replaces it, can change
// whether the package is patched, and every entry's patched is unknown, as npm's is.
func yarnBerryResult(declared string, entries []*yarnEntry, cut bool) parseResult {
	// Berry keeps one package per locator, the last entry's that resolves to it, with that entry's
	// version and dependencies (originalPackages in setupResolutions in Project.ts at
	// @yarnpkg/cli/4.9.2), and its writer gives each locator one entry, with every descriptor in
	// its header, so two entries with one resolution, whose union this table would read, are not
	// modeled.
	resolutions := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.resolution == "" {
			continue
		}
		if _, repeated := resolutions[entry.resolution]; repeated {
			return parseResult{FormUnmodeled: true}
		}
		resolutions[entry.resolution] = struct{}{}
	}
	gathered := newCollector(declared)
	readings := yarnLockPatchReadings[declared]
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
			if undecided := yarnPatchSource(&found, spec, readings); undecided {
				gathered.drop()
				continue
			}
		default:
			if !versionRe.MatchString(entry.version) {
				continue
			}
			found.resolved = spec
			// Berry writes a git dependency fetched over http or https with a commit fragment, and
			// one over git, ssh or a `git+` scheme is git by its scheme. One whose fragment may or
			// may not name the commit is dropped and counted.
			if protocol == "http" || protocol == "https" {
				git, decided := yarnGitCommit(spec)
				if !decided {
					gathered.drop()
					continue
				}
				if git {
					found.kind = kindGit
				}
			}
		}
		found.patchUnknown = found.patchUnknown || cut
		gathered.add(found)
	}
	return gathered.finish()
}

// yarnPatchSource marks a candidate from a `patch:` locator as patched, keyed by the locator, which
// names the patch files and their hash, so two patches of one version are two entries. Its kind and
// location are those of the locator it patches, whose fetcher supplies the bytes (patchPackage in
// PatchFetcher.ts calls opts.fetcher.fetch on parseLocator's sourceLocator), so
// `patch:lodash@npm%3A4.17.21#...` is remote, as `lodash@npm:4.17.21` is. Yarn writes that locator
// URL-encoded before the first `#` (makeRange in structUtils.ts), and parseRange decodes it whole,
// name included, and the patch paths between the `#` and `::`, with decodeURIComponent. A patch
// with no `#`, or a `::` before it, has no source, which parseSpec refuses. A patched locator can
// itself be a `patch:` one, which is unwrapped in turn, at most yarnPatchDepth deep. A locator that
// does not decode, is a workspace or virtual locator, or is nested deeper gives no kind. undecided
// reports an http or https source yarnGitCommit cannot decide git or remote, whose entry is
// dropped and counted.
//
// The candidate is patched only when a patch path at some depth lacks the `optional` flag, as
// PatchFetcher stops the install when such a patch fails to apply. It reports an optional patch
// that fails with a warning, PATCH_HUNK_FAILED, and fetches the package without it, and nothing
// the table reads records that: the locator and its lockfile entry are unchanged, and the
// checksum is the archive's, whatever applied. So a locator whose every patch is optional, as
// each of Yarn's builtin compatibility patches is, or that names none, is unknown, and so is one
// whose patch paths do not decode, or that is nested too deep to read. Yarn's majors mark an
// optional path differently, so readings are the majors that may have written the file, and the
// candidate is patched only when every one of them finds a required path, since the table cannot
// choose between them.
func yarnPatchSource(found *candidate, spec string, readings []yarnPatchReading) (undecided bool) {
	found.patch = locationIdentity(spec)
	found.patchUnknown = true
	// failed are the readings under which Yarn throws loading a patch: a relative path with no
	// parent locator (loadPatchFiles in patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2).
	var required, every, failed yarnPatchReading
	for _, reading := range readings {
		every |= reading
	}
	// A patch list or an inner locator that does not decode, which Yarn's parseRange refuses,
	// or a layer past yarnPatchDepth, which may not decode, leaves the candidate unknown
	// whatever another depth names.
	undecodable := false
	defer func() {
		found.patchUnknown = undecodable || every == 0 || required&^failed != every
	}()
	reference := spec
	for depth := 0; ; depth++ {
		rest, nested := strings.CutPrefix(reference, "patch:")
		if !nested {
			break
		}
		if depth == yarnPatchDepth {
			undecodable = true
			return
		}
		// parseRange's RANGE_REGEX (structUtils.ts at 4.9.2) reads a source only when a `#`
		// follows it with no `::` before, and parseSpec refuses a patch with no source.
		hash, params := strings.IndexByte(rest, '#'), strings.Index(rest, "::")
		if hash < 0 || (params >= 0 && params < hash) {
			undecodable = true
			return
		}
		source, fragment := rest[:hash], rest[hash+1:]
		// RANGE_REGEX reads the selector and bindings with `.`, which stops at a line
		// terminator, so parseRange refuses a patch with one there.
		if strings.ContainsAny(fragment, "\n\r\u2028\u2029") {
			undecodable = true
			return
		}
		selector, bindings, bound := strings.Cut(fragment, "::")
		// querystring.parse, which parseRange uses at 2.4.3, 3.8.7 and 4.9.2, reads at most
		// 1,000 fields, empty ones included (maxKeys in Node's querystring), so a binding string
		// with more is not read as written, and leaves the patch unknown. The source is still
		// unwrapped for its kind and location.
		if bound && strings.Count(bindings, "&") >= yarnMaxBindingFields {
			undecodable = true
		}
		// A parent no fetcher supports leaves the patch unknown, and the source is still
		// unwrapped for its kind and location.
		if bound {
			parses, fetchable := yarnParentLocatorParses(bindings)
			if !parses {
				undecodable = true
				return
			}
			undecodable = undecodable || !fetchable
		}
		// decodeURIComponent also refuses an escape that is not UTF-8, which PathUnescape keeps.
		paths, err := url.PathUnescape(selector)
		undecodable = undecodable || err != nil || !utf8.ValidString(paths)
		parent := bound && yarnBindingsNameLocator(bindings)
		for _, reading := range readings {
			// A path with a NUL, or one that is empty as this major reads it, also after Yarn 4's
			// flags or Yarn 3's `~`, which is read relative to the parent as its directory, is one
			// loadPatchFiles fails to read whether or not the path is optional, so what applied is
			// not known.
			if yarnPatchPathUnreadable(paths, reading) {
				undecodable = true
			}
			if yarnPatchRequired(paths, reading) {
				required |= reading
			}
			if !parent && yarnPatchNeedsParent(paths, reading) {
				failed |= reading
			}
		}
		// parseRange decodes the whole source with decodeURIComponent, and parseLocator then
		// splits it, so an escape in the name is decoded too, and throws for a source its loose
		// pattern refuses or whose reference is `unknown`.
		// The inner reference is the one parseLocator reads, after a scope that may contain `@`.
		decoded, err := url.PathUnescape(source)
		inner, parses := yarnLocatorReference(decoded)
		if err != nil || !utf8.ValidString(decoded) || !parses || inner == "" {
			undecodable = true
			return
		}
		reference = inner
	}
	switch protocol, _, _ := strings.Cut(reference, ":"); protocol {
	case "npm":
		found.kind = kindRemote
		if strings.Contains(reference, "::") {
			found.resolved, found.locationUnread = yarnArchiveURL(reference)
		}
		// PatchFetcher fetches the source before it applies any patch, and an `npm:` source
		// neither npm fetcher supports throws, so nothing was patched.
		undecodable = undecodable || !yarnNpmFetchable(reference)
	case "workspace":
	case "virtual":
		// VirtualFetcher fetches the reference after the `#`, and throws with none, so whether
		// the source is fetched is not modeled.
		undecodable = true
	default:
		found.resolved = reference
		if protocol == "http" || protocol == "https" {
			git, decided := yarnGitCommit(reference)
			if !decided {
				return true
			}
			if git {
				found.kind = kindGit
			}
		}
		// Only a source yarnFetchable reads, or a `file:` or `portal:` one yarnFileStyleFetched
		// reads, is known fetched. Another fetcher may refuse a source, such as GitFetcher one isGitUrl
		// refuses, and MultiFetcher throws FETCHER_NOT_FOUND for a protocol none supports, so the
		// patch is unknown, and the source still gives the kind and location.
		undecodable = undecodable || (protocol != "file" && protocol != "portal") ||
			!yarnFileStyleFetched(reference)
	}
	return false
}

// yarnFileStyleFetched reports whether FileFetcher or PortalFetcher fetches a `file:` or `portal:`
// reference, read only in a form fully checked here (parseFileStyleRange, fileUtils.ts and
// PortalFetcher.ts at @yarnpkg/cli/4.9.2). parseRange splits the reference as RANGE_REGEX does,
// at the first `#` before any `::` and then at the first `::`, and decodes the source and the
// selector with decodeURIComponent, which throws for an escape that is not UTF-8. querystring
// reads at most yarnMaxBindingFields fields of the bindings, and parseFileStyleRange requires one
// `locator` among them, as a repeated key is an array, which parseLocator reads strictly, with a
// reference, after yarnBindingValue decodes it. Node's fs refuses a path with a NUL. A path that is not absolute is read below the
// parent's, which is fetched first, so the parent must be one yarnFetchable reads. A line terminator anywhere, which RANGE_REGEX's `.`
// stops at, leaves the reference unread.
func yarnFileStyleFetched(reference string) bool {
	if strings.ContainsAny(reference, "\n\r\u2028\u2029") {
		return false
	}
	_, rest, _ := strings.Cut(reference, ":")
	selector, bindings, bound := rest, "", false
	hash, params := strings.IndexByte(rest, '#'), strings.Index(rest, "::")
	if hash >= 0 && (params < 0 || hash < params) {
		source := rest[:hash]
		if decoded, err := url.PathUnescape(source); err != nil || !utf8.ValidString(decoded) {
			return false
		}
		selector, bindings, bound = strings.Cut(rest[hash+1:], "::")
	} else if params >= 0 {
		selector, bindings, bound = rest[:params], rest[params+2:], true
	}
	path, err := url.PathUnescape(selector)
	if err != nil || !utf8.ValidString(path) || strings.IndexByte(path, 0) >= 0 || !bound ||
		strings.Count(bindings, "&") >= yarnMaxBindingFields {
		return false
	}
	locators, parent := 0, ""
	for binding := range strings.SplitSeq(bindings, "&") {
		rawKey, rawValue, _ := strings.Cut(binding, "=")
		if querystringUnescape(rawKey) != "locator" {
			continue
		}
		if locators++; locators > 1 {
			return false
		}
		value, written := yarnBindingValue(rawValue)
		inner, parses := yarnLocatorReference(value)
		if !written || !parses || inner == "" {
			return false
		}
		parent = inner
	}
	return locators == 1 && (strings.HasPrefix(path, "/") || yarnFetchable(parent))
}

// yarnBindingValue decodes a binding's value, and reports false for one decodeURIComponent throws
// for, with a `%` not followed by two hex digits or escaped bytes that are not UTF-8. Yarn writes
// each binding with querystring.stringify (bindLocator and makeRange in structUtils.ts at 2.4.3,
// 3.8.7 and 4.9.2), which writes no such value, and Node reads one by a fallback that also keeps
// only the low byte of every other character (unescapeBuffer in lib/querystring.js), so what it
// gives is not modeled.
func yarnBindingValue(raw string) (string, bool) {
	decoded, err := url.QueryUnescape(raw)
	if err != nil || !utf8.ValidString(decoded) {
		return "", false
	}
	return decoded, true
}

// yarnMaxBindingFields is querystring.parse's default maxKeys.
const yarnMaxBindingFields = 1000

// querystringUnescape decodes a binding's key, or a patch's version, as Node's querystring.parse does: `+` is a
// space, and when decodeURIComponent throws, for a bad escape or bytes that are not UTF-8, each
// escape of two hex digits is decoded and any other `%` is kept as written, with bytes that are not
// UTF-8 read as U+FFFD (qsUnescape and unescapeBuffer in lib/querystring.js), so a bad escape in
// one binding does not hide another. The fallback leaves a `%`, a U+FFFD or another character
// outside ASCII in what it gives, here and in Node, so it never gives a key this file compares or a
// semantic version. Any other value is read by yarnBindingValue.
func querystringUnescape(text string) string {
	text = strings.ReplaceAll(text, "+", " ")
	if decoded, err := url.PathUnescape(text); err == nil && utf8.ValidString(decoded) {
		return decoded
	}
	decoded := make([]byte, 0, len(text))
	for index := 0; index < len(text); index++ {
		if text[index] == '%' && index+2 < len(text) {
			if octet, err := strconv.ParseUint(text[index+1:index+3], 16, 8); err == nil {
				decoded, index = append(decoded, byte(octet)), index+2
				continue
			}
		}
		decoded = append(decoded, text[index])
	}
	return strings.ToValidUTF8(string(decoded), "\uFFFD")
}

// yarnParentLocatorParses reports whether parseSpec gets past a patch's bindings, and whether a
// fetcher Yarn bundles supports the parent they name. parseSpec reads them with
// querystring.parse, which splits at `&` and `=` and decodes `+` and percent escapes, and hands a
// `locator` binding given once to parseLocator, which throws for a string its loose pattern does
// not match, such as `/` or an empty one, or whose reference is `unknown` (patchUtils.ts and
// structUtils.ts at @yarnpkg/cli/4.9.2). A locator with no reference, which parseLocator gives the
// reference `unknown`, parses, but loadPatchFiles then fetches it and no fetcher supports it, so
// it is read as refused too. Only the first yarnMaxBindingFields fields are read, as querystring
// reads them, and a single locator yarnBindingValue does not read leaves both the parent and the
// patch unknown, reported as one that parses and is not fetchable. A repeated binding, which querystring makes an
// array that parseSpec passes over, is counted before any value is weighed. A single locator must
// also be one yarnFetchable reads as fetchable, because loadPatchFiles fetches it before it reads
// any patch file, whatever the patch's path.
func yarnParentLocatorParses(bindings string) (parses, fetchable bool) {
	var locators []string
	fields := 0
	for binding := range strings.SplitSeq(bindings, "&") {
		if fields++; fields > yarnMaxBindingFields {
			break
		}
		rawKey, rawValue, _ := strings.Cut(binding, "=")
		if querystringUnescape(rawKey) == "locator" {
			locators = append(locators, rawValue)
		}
	}
	if len(locators) != 1 {
		return true, true
	}
	locator, written := yarnBindingValue(locators[0])
	if !written {
		return true, false
	}
	reference, parses := yarnLocatorReference(locator)
	if !parses || reference == "" {
		return false, false
	}
	return true, yarnFetchable(reference)
}

// yarnFetchable reports whether a reference Yarn fetches before it applies a patch, the patch's
// parent, is one a fetcher Yarn bundles supports, as MultiFetcher throws FETCHER_NOT_FOUND for a
// reference no fetcher supports (patchUtils.ts and MultiFetcher.ts at 2.4.3, 3.8.7 and 4.9.2).
// Only the parents Yarn writes in practice are read: a `workspace:` one, which WorkspaceFetcher
// supports whatever follows the protocol, and an `npm:` one yarnNpmFetchable accepts. Any other
// protocol, whose fetcher may refuse it, is not modeled, and leaves the patch unknown.
func yarnFetchable(reference string) bool {
	return strings.HasPrefix(reference, "workspace:") || yarnNpmFetchable(reference)
}

// yarnNpmFetchable reports whether one of Yarn's npm fetchers supports an `npm:` reference.
// NpmSemverFetcher takes a selector semver.valid accepts with no `__archiveUrl` (it reads new
// URL(reference).pathname, so the selector is limited to characters the URL keeps as written),
// and NpmHttpFetcher takes such a selector before `::` with an `__archiveUrl` binding
// querystring gives as one string, as yarnArchiveURL reads it (plugin-npm at 4.9.2).
func yarnNpmFetchable(reference string) bool {
	selector, npm := strings.CutPrefix(reference, "npm:")
	if !npm {
		return false
	}
	selector, _, bound := strings.Cut(selector, "::")
	if bound {
		if archiveURL, unread := yarnArchiveURL(reference); archiveURL == "" || unread {
			return false
		}
	}
	const urlKept = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+-"
	if strings.Trim(selector, urlKept) != "" {
		return false
	}
	_, _, _, valid := corepackSemver(selector)
	return valid
}

// yarnLocatorReference returns a locator's reference as Yarn's parseLocator reads it, and whether
// it reads the locator: its loose pattern must match, and its reference must not be `unknown`
// (tryParseLocator in structUtils.ts at 4.9.2).
func yarnLocatorReference(locator string) (string, bool) {
	// makeIdent refuses a scope that starts with `@`.
	match := yarnLooseLocatorRe.FindStringSubmatch(locator)
	if match == nil || strings.HasPrefix(match[1], "@") || match[3] == "unknown" {
		return "", false
	}
	return match[3], true
}

// yarnLooseLocatorRe is LOCATOR_REGEX_LOOSE in structUtils.ts, with JavaScript's `.`, which
// stops at a line terminator, written out.
var yarnLooseLocatorRe = regexp.MustCompile(
	`^(?:@([^/]+?)/)?([^@/]+?)(?:@([^\n\r\x{2028}\x{2029}]+))?$`)

// yarnPatchDepth is how many `patch:` locators nested in one another yarnPatchSource unwraps.
const yarnPatchDepth = 8

// yarnPatchReading is one Yarn major's way of marking a patch path optional, as a bit so a set of
// them is one value.
type yarnPatchReading uint8

const (
	// yarnPatchNoOptional: Yarn 2 has no optional patch, and a leading `~` is part of the path
	// (patchUtils.ts at @yarnpkg/cli/2.4.3).
	yarnPatchNoOptional yarnPatchReading = 1 << iota
	// yarnPatchTilde: Yarn 3 marks an optional path with a leading `~`, `~/` included, and removes
	// it (visitPatchPath and extractPatchFlags in patchUtils.ts at @yarnpkg/cli/3.0.0 to 3.8.7).
	yarnPatchTilde
	// yarnPatchFlags: Yarn 4 reads a path's flags as the words before its last `!`, separated by
	// `!`, as in `optional!builtin<compat/typescript>`, and a path starting `~/` is in the project
	// (extractPatchFlags and visitPatchPath at @yarnpkg/cli/4.0.0-rc.1 and later).
	yarnPatchFlags
)

// yarnLockPatchReadings maps a yarn.lock `__metadata` version to the majors that write it:
// LOCKFILE_VERSION is 3 in the 2.0 release candidates, 4 in 2.x and 3.0, 5 in 3.1, 6 in 3.2 to
// 3.8.7, and 7 and later in 4.x, so version 4 is read both ways.
var yarnLockPatchReadings = map[string][]yarnPatchReading{
	"3": {yarnPatchNoOptional}, "4": {yarnPatchNoOptional, yarnPatchTilde},
	"5": {yarnPatchTilde}, "6": {yarnPatchTilde}, "7": {yarnPatchFlags}, "8": {yarnPatchFlags},
	"9": {yarnPatchFlags}, "10": {yarnPatchFlags},
}

// yarnAnyPatchReadings are for an install record, which does not say which Yarn major wrote it.
var yarnAnyPatchReadings = []yarnPatchReading{yarnPatchNoOptional, yarnPatchTilde, yarnPatchFlags}

// yarnPatchRequired reports whether a locator's patch paths, separated by `&` (parseSpec in
// plugin-patch's patchUtils.ts), name one that is not optional as reading reads it.
func yarnPatchRequired(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	// SplitSeq yields each path without a slice of them all, which a list up to the size cap
	// would make for each reading.
	for path := range strings.SplitSeq(paths, "&") {
		optional, named := false, path
		switch reading {
		case yarnPatchTilde:
			optional, named = strings.HasPrefix(path, "~"), strings.TrimPrefix(path, "~")
		case yarnPatchFlags:
			if index := strings.LastIndexByte(path, '!'); index >= 0 {
				// Each flag is checked without a slice of them all.
				for flag := range strings.SplitSeq(path[:index], "!") {
					optional = optional || flag == "optional"
				}
				named = path[index+1:]
			}
		}
		// A builtin's source comes from a plugin's getBuiltinPatch hook, and PatchFetcher skips
		// a patch whose source is null, optional or not (loadPatchFiles and PatchFetcher.ts at
		// 4.9.2), so a builtin proves nothing about what applied.
		if !optional && !yarnBuiltinRe.MatchString(named) {
			return true
		}
	}
	return false
}

// yarnPatchPathUnreadable reports whether a locator's patch paths, when it has any, include one
// that is empty as reading reads it, names a directory with a final `/`, is absolute and ends in
// `.` or `..` outside Windows, or is not a builtin and has a NUL, which Node's readFile refuses on
// every platform, so loadPatchFiles fails to read it (patchUtils.ts at 2.4.3, 3.8.7 and 4.9.2):
// Yarn 2 takes `~` and `!` as text, Yarn 3 removes one leading `~`, and Yarn 4 reads the name after
// the last `!`, keeping a bare `~` as text and reading `~/` as the project's directory.
func yarnPatchPathUnreadable(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	for written := range strings.SplitSeq(paths, "&") {
		patchPath := yarnPatchPathRead(written)
		named := patchPath
		switch reading {
		case yarnPatchTilde:
			named = strings.TrimPrefix(patchPath, "~")
		case yarnPatchFlags:
			named = patchPath[strings.LastIndexByte(patchPath, '!')+1:]
		}
		if strings.IndexByte(named, 0) >= 0 && !yarnBuiltinRe.MatchString(named) {
			return true
		}
		// Yarn 4's `~/` names the project's directory, and a name after it is read from there.
		// On Windows a drive's root, as in `/C:` or `C:/a/..`, and a UNC share's root, as in
		// `//server/share/a/..`, are directories too. A name after flags, which the portable
		// form did not reach, is read as Windows reads it, as fromPortablePath leaves it.
		if patchPathNamesDirectory(named) || reading == yarnPatchFlags &&
			patchPathNamesDirectory(strings.TrimPrefix(named, "~/")) {
			return true
		}
		if root := path.Clean(yarnPortablePath(named)); windowsPaths &&
			(windowsDriveRoot(root) || windowsShareRoot(root)) {
			return true
		}
		// onAbsolute reads an absolute path as written, where onRelative and onProject join theirs
		// with ppath.join, which removes a final `.` or `..`. Outside Windows the system resolves
		// that final name to a directory or fails, so such an absolute path is never read as a
		// file. Node on Windows resolves an absolute path before opening it, so there it names
		// what path.Clean gives.
		if !windowsPaths && strings.HasPrefix(named, "/") &&
			(strings.HasSuffix(named, "/.") || strings.HasSuffix(named, "/..")) {
			return true
		}
	}
	return false
}

// yarnPatchPathRead is a patch path as Yarn reads it on the scan's platform: in portable form on
// Windows, and as written elsewhere, where `\` is part of a name.
func yarnPatchPathRead(written string) string {
	if windowsPaths {
		return yarnPortablePath(written)
	}
	return written
}

// windowsDrive reports whether a path starts with a drive letter and its colon, as in `C:`.
func windowsDrive(name string) bool {
	return len(name) >= 2 && name[1] == ':' &&
		(name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z')
}

// windowsDriveRoot reports whether a cleaned path is a drive alone, as in `C:` or `/C:`.
func windowsDriveRoot(cleaned string) bool {
	cleaned = strings.TrimPrefix(cleaned, "/")
	return len(cleaned) == 2 && windowsDrive(cleaned)
}

// windowsPaths reports whether patch paths are read as Node and Yarn read them on Windows, where
// `\` separates names and a drive letter or a UNC share starts an absolute path, which they are
// only on Windows (npath.toPortablePath at 4.9.2, and Node's path module).
var windowsPaths = runtime.GOOS == "windows"

// yarnPortablePath is a patch path as Yarn on Windows reads it: parseSpec passes each path to
// npath.toPortablePath (patchUtils.ts at 4.9.2), which turns each `\` into `/`, puts `/` before
// a drive letter, as in `/C:/a.patch`, and writes a UNC path `//server/share` as
// `/unc/server/share`, and `//./` as `/unc/.dot/` (toPortablePathWin32 in fslib's path.ts).
func yarnPortablePath(patchPath string) string {
	portable := strings.ReplaceAll(patchPath, `\`, "/")
	switch {
	case windowsDrive(portable):
		portable = "/" + portable
	case strings.HasPrefix(portable, "//./"):
		portable = "/unc/.dot/" + portable[len("//./"):]
	case strings.HasPrefix(portable, "//"):
		portable = "/unc/" + portable[len("//"):]
	}
	return portable
}

// windowsShareRoot reports whether a cleaned portable path is a UNC share's root or above, as in
// `/unc/server/share` or `/unc/server`, or a device path's first name, as in `/unc/.dot/C:`, which
// Yarn reads as `\\server\share` or `\\.\C:` and fails to read as a file.
func windowsShareRoot(cleaned string) bool {
	if cleaned == "/unc" || cleaned == "/unc/.dot" {
		return true
	}
	if rest, found := strings.CutPrefix(cleaned, "/unc/.dot/"); found {
		return !strings.Contains(rest, "/")
	}
	rest, found := strings.CutPrefix(cleaned, "/unc/")
	return found && strings.Count(rest, "/") <= 1
}

// patchPathNamesDirectory reports whether a patch path names a directory whatever is on the disk:
// an empty one, one ending in `/`, and one whose dot segments resolve to its base or above, such
// as `.`, `a/..` or `..`. Yarn's loadPatchFiles and arborist's #applyPatch join it to a directory
// and read it as a file, which fails (EISDIR), so the install stops even for an optional patch.
func patchPathNamesDirectory(name string) bool {
	if name == "" || strings.HasSuffix(name, "/") {
		return true
	}
	cleaned := path.Clean(name)
	return cleaned == "." || cleaned == "/" || cleaned == ".." || strings.HasSuffix(cleaned, "/..")
}

// patchPathPlain reports whether a pnpm or Bun patch path is a plain relative file path, one that
// both read as a patch file on every platform: not starting with `/`, with no `\`, `:` or NUL, and
// not naming a directory as patchPathNamesDirectory reads it. pnpm joins the path to the lockfile's
// directory (`path.join` in `install/index.ts` at v9.15.9 and v10.33.0) and Bun a relative one to
// the project's (resolve_patchfile_path in patch_install.rs at bun-v1.4.5), and both fail to read a
// directory as a patch. Any other path, which may name a directory, an absolute path or a drive, is
// not plain. bunPatchPathPlain also takes an absolute path, which Bun reads as written.
func patchPathPlain(name string) bool {
	return !strings.HasPrefix(name, "/") && !strings.ContainsAny(name, "\\:\x00") &&
		!patchPathNamesDirectory(name)
}

// yarnPatchNeedsParent reports whether a reading takes any of a locator's patch paths as relative,
// which Yarn reads from the parent locator's files (visitPatchPath in patchUtils.ts): not a
// builtin, not absolute, and for Yarn 4 not a `~/` path in the project. Yarn 4 removes the flags
// before the last `!` and Yarn 3 a leading `~` first, as yarnPatchRequired does.
func yarnPatchNeedsParent(paths string, reading yarnPatchReading) bool {
	if paths == "" {
		return false
	}
	for written := range strings.SplitSeq(paths, "&") {
		patchPath := yarnPatchPathRead(written)
		named := patchPath
		switch reading {
		case yarnPatchTilde:
			named = strings.TrimPrefix(patchPath, "~")
		case yarnPatchFlags:
			if index := strings.LastIndexByte(patchPath, '!'); index >= 0 {
				named = patchPath[index+1:]
			}
			if strings.HasPrefix(named, "~/") {
				continue
			}
		}
		if !yarnBuiltinRe.MatchString(named) && !strings.HasPrefix(named, "/") {
			return true
		}
	}
	return false
}

// yarnBindingsNameLocator reports whether a patch locator's bindings after `::` name exactly one
// non-empty `locator`, the parent a relative patch path is read from. querystring.parse makes a
// repeated key an array, and parseSpec takes the parent only when it is a string (patchUtils.ts
// at 2.4.3, 3.8.7 and 4.9.2), so a repeated one names none. Only the first yarnMaxBindingFields
// fields are read, as querystring reads them.
func yarnBindingsNameLocator(bindings string) bool {
	named, fields := 0, 0
	for binding := range strings.SplitSeq(bindings, "&") {
		if fields++; fields > yarnMaxBindingFields {
			break
		}
		rawKey, rawValue, _ := strings.Cut(binding, "=")
		if querystringUnescape(rawKey) != "locator" {
			continue
		}
		if named++; rawValue == "" {
			return false
		}
	}
	return named == 1
}

// yarnBuiltinRe is BUILTIN_REGEXP in patchUtils.ts, a patch path naming a builtin patch.
var yarnBuiltinRe = regexp.MustCompile(`^builtin<([^>]+)>$`)

// yarnGitCommit reports whether a locator's fragment names a git commit, as a git dependency
// fetched over https does. Yarn writes the fragment with querystring.stringify of the extra
// parameters followed by `commit` (resolveUrl in plugin-git's gitUtils.ts in yarnpkg/berry), so
// `#workspace=packages%2Fa&commit=<hash>` names one too, and the fragment is read as a query.
// querystring.parse reads at most its first 1,000 fields and keeps a field whose value does not
// decode, which Go's url.ParseQuery skips, so each key is compared as written, with no value
// decoded. decided is false when no key among those fields is `commit` as written and one has a
// percent escape, which querystring may decode to `commit`.
func yarnGitCommit(locator string) (git, decided bool) {
	_, fragment, found := strings.Cut(locator, "#")
	if !found {
		return false, true
	}
	escaped, fields := false, 0
	for field := range strings.SplitSeq(fragment, "&") {
		if fields++; fields > yarnMaxBindingFields {
			break
		}
		key, _, _ := strings.Cut(field, "=")
		if key == "commit" {
			return true, true
		}
		escaped = escaped || strings.Contains(key, "%")
	}
	return false, !escaped
}

// yarnArchiveURL returns the `__archiveUrl` parameter of an `npm:` locator, which Yarn adds when a
// tarball is not at the registry's usual path, or "" when there is none. Yarn writes a locator's
// parameters with querystring.stringify and reads them with querystring.parse (structUtils.ts in
// yarnpkg/berry), so the value is decoded as a query value, `+` as a space. A value that does not
// decode is returned as "" with unread true, so the entry is listed with no host and the value
// is counted as dropped. NpmHttpFetcher fetches only a value querystring gives as one string
// (plugin-npm at 4.9.2), so a repeated binding, an array, or one past querystring's 1,000th field,
// which it does not read, is unread too.
func yarnArchiveURL(locator string) (archiveURL string, unread bool) {
	_, params, found := strings.Cut(locator, "::")
	if !found {
		return "", false
	}
	bindings, fields := 0, 0
	for field := range strings.SplitSeq(params, "&") {
		fields++
		rawKey, rawValue, _ := strings.Cut(field, "=")
		// querystring decodes the key too, leniently.
		if querystringUnescape(rawKey) != "__archiveUrl" {
			continue
		}
		// A binding past the 1,000th field is not read, and names the location only when no
		// binding before it does, which no fetcher then takes.
		if fields > yarnMaxBindingFields {
			return archiveURL, bindings == 0
		}
		bindings++
		decoded, written := yarnBindingValue(rawValue)
		if !written || bindings > 1 {
			return "", true
		}
		archiveURL = decoded
	}
	return archiveURL, false
}
