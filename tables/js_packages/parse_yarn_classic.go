package js_packages

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parseYarnClassic reads the packages of a Yarn Classic (v1) yarn.lock, one without Berry's
// `__metadata` section. It reads a file whose lines are all ones Yarn 1.22.22's writer emits, in
// the places it emits them (_stringify in src/lockfile/stringify.js), or all ones npm 7.0.0 to
// 9.0.0 write when they update a project's yarn.lock (classicLines), and any other line leaves the
// file FormUnmodeled, at the line where the form that reads further stops, with nothing listed,
// because Yarn 1's reader reads some such lines differently from a line scanner, and falls back to
// js-yaml for others. The lines read in Yarn's form are:
//
//   - a blank line, or a comment with its `#` at column 0, before a header or at the file's end,
//     because Yarn 1's parser ends the whole file at an indented line after one;
//   - a header at column 0, its descriptors joined by `, ` and ended by `:`;
//   - a field at two spaces per level below its header, `key value`, or `key:` followed by the
//     fields of its block one level deeper, where several keys joined by `, ` share one block;
//   - for a block with no fields, a line of only the spaces of the level it would have.
//
// A key or a string value is written bare when stringify.js's shouldWrapKey does not wrap it, and
// otherwise as JSON.stringify writes it, and a value can also be a number or a boolean, except for
// an entry's name, version, resolved and integrity, which are strings, and no entry has a block
// under one of those four keys. A file without Classic's `# yarn lockfile v1` line is not a
// yarn.lock, which is malformed when it has any content and empty otherwise. A CR not followed by a
// LF makes the file FormUnmodeled at its line, as Yarn 1's lexer reads one as a line break in some
// places and reads the whole file with js-yaml, which ends a line at one, when its parser fails.
func parseYarnClassic(data []byte) parseResult {
	if !classicHasMarker(data) {
		malformed := false
		forEachLine(data, func(_ int, line string) bool {
			trimmed := strings.Trim(line, " \t")
			malformed = trimmed != "" && trimmed[0] != '#'
			return !malformed
		})
		return parseResult{Malformed: malformed}
	}
	if lone := classicCarriageReturn(data); lone > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: lone}
	}
	result := classicLines(data, false)
	if result.FormUnmodeled {
		if npm := classicLines(data, true); !npm.FormUnmodeled || npm.ErrorLine > result.ErrorLine {
			return npm
		}
	}
	return result
}

// classicLines reads a Classic yarn.lock's lines in the one form its writer emits: Yarn's, as
// parseYarnClassic says, or, when npm is set, npm's. npm 7.0.0 to 9.0.0 write a yarn.lock that is
// already there on each install (toString in arborist's yarn-lock.js at v7.0.0 and v8.19.4), with
// every descriptor, key and value as JSON.stringify writes it, quoted whether or not Yarn would
// quote it, an entry's integrity, resolved and version as its only fields, `dependencies:` and
// `optionalDependencies:` bare, each a block of strings, and an entry with none of these as its
// header alone. npm 9.0.1 and later quote as Yarn does. Yarn 1's lexer (tokenise in
// src/lockfile/parse.js at v1.22.22) makes the same token of a string either way.
func classicLines(data []byte, npm bool) parseResult {
	var entries []*yarnEntry
	var current *yarnEntry
	// Past maxRecordsPerFile records the scan reads on, to check each line, without keeping
	// another entry.
	var budget recordBudget
	classicKeys := 0
	flush := func() {
		if current != nil && budget.record() {
			entries = append(entries, current)
		}
		current = nil
	}
	// open is the deepest level a line can be at: 0 before the first header, and after a line
	// the level of its fields when it opens a block, or its own otherwise. opened is set after a
	// line that opens a block, whose next line is at that block's level, and gap after a blank or
	// comment line, whose next content line is a header. The writer also puts a blank line before
	// each header after the first, which is not required, as Yarn 1 reads a header the same way
	// without one. content is set once any line other than a blank or comment line is read.
	open, opened, gap, content := 0, false, false, false
	unmodeled, openedLine := 0, 0
	forEachLine(data, func(number int, line string) bool {
		spaces := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case line == "" || line[0] == '#':
			// The writer emits a comment only above the first header, but Yarn 1's lexer skips
			// any at column 0, unless its lockfile version is above 1, which the reader refuses.
			if opened && (!npm || open != 1) || line != "" && classicVersionComment(line) {
				unmodeled = number
			}
			gap, opened = true, false
			return unmodeled == 0
		case spaces == len(line):
			// Yarn writes an empty block as its level's spaces alone on a line, and npm leaves it out.
			if npm || !opened || spaces != 2*open {
				unmodeled = number
				return false
			}
			open, opened = open-1, false
			return true
		}
		level := spaces / 2
		if spaces%2 == 1 || (gap || !content) && level > 0 || opened && level != open ||
			level > open {
			unmodeled = number
			return false
		}
		content, gap, opened = true, false, false
		npmBlock := npm && (line == "  dependencies:" || line == "  optionalDependencies:")
		first, count, after, ok := classicKeyList(line[spaces:], npm && !npmBlock, nil)
		switch {
		case !ok || npm && level > 0 && after == ":" && !npmBlock:
			unmodeled = number
			return false
		case after == ":":
			// The writer writes an entry's name, version, resolved and integrity as strings, so a
			// block that assigns one, which Yarn 1's parser reads as an object that replaces the
			// string, is not its form.
			if level == 1 && classicAssignsScalar(line[spaces:]) {
				unmodeled = number
				return false
			}
			if level == 0 {
				flush()
				if !budget.recordsSpent {
					// Only the descriptors the key cap leaves room for are kept, and always the
					// first, which names the entry.
					keys := make([]string, 0, max(1, min(count, maxYarnClassicKeys-classicKeys)))
					_, _, _, _ = classicKeyList(line, npm, &keys)
					current = classicHeader(keys, count, &classicKeys)
				}
			}
			open, opened, openedLine = level+1, true, number
			return true
		}
		value, scalar := strings.CutPrefix(after, " ")
		quoted := false
		if scalar {
			value, quoted, scalar = classicValue(value, npm)
		}
		// The writer joins keys only for a block, and writes no value at column 0, and an entry's
		// name, version, resolved and integrity only as strings, where Yarn 1's lexer reads a bare
		// boolean or number as that type. npm writes only the last three.
		if !scalar || count > 1 || level == 0 || level == 1 && classicScalarFields[first] && !quoted ||
			npm && level == 1 && (first == "name" || !classicScalarFields[first]) {
			unmodeled = number
			return false
		}
		open = level
		if level == 1 && current != nil {
			switch first {
			case "name":
				current.packageName = value
			case "version":
				current.version = value
			case "resolved":
				current.resolved = value
			case "integrity":
				current.integrity = value
			}
		}
		return true
	})
	// A block the file ends in is not empty as Yarn writes one, and is an entry with no field as
	// npm does.
	if unmodeled == 0 && opened && (!npm || open != 1) {
		unmodeled = openedLine
	}
	if unmodeled > 0 {
		return parseResult{FormUnmodeled: true, ErrorLine: unmodeled}
	}
	flush()
	keyCapped := false
	for _, entry := range entries {
		keyCapped = keyCapped || entry.keysPartial
	}
	result := yarnClassicResult(yarnLastEntries(entries))
	budget.mark(&result)
	if keyCapped {
		result.KeyLimit = maxYarnClassicKeys
	}
	return result
}

// classicHasMarker reports whether a file has Classic's marker as a line of its own, as
// stringify.js writes it. Yarn 1's reader refuses a version above 1, so `# yarn lockfile v10` is
// not the marker. The lines are compared without converting them to strings.
func classicHasMarker(data []byte) bool {
	for len(data) > 0 {
		var line []byte
		line, data = nextLine(data)
		if bytes.Equal(line, []byte(yarnClassicMarker)) {
			return true
		}
	}
	return false
}

// classicVersionRe is VERSION_REGEX in src/lockfile/parse.js at v1.22.22, which onComment tests
// against each comment, trimmed.
var classicVersionRe = regexp.MustCompile(`^yarn lockfile v(\d+)$`)

// classicVersionComment reports whether a comment line may declare a lockfile version above 1,
// which Yarn 1's onComment throws for, after which parse() reads the file with js-yaml instead.
// onComment trims the comment with JavaScript's String.prototype.trim, so the comment is trimmed
// of every character either that or Go's unicode.IsSpace counts as white space, U+FEFF and U+0085
// included, and a comment that may be such a declaration is reported as one.
func classicVersionComment(line string) bool {
	match := classicVersionRe.FindStringSubmatch(strings.TrimFunc(line[1:], func(char rune) bool {
		return unicode.IsSpace(char) || char == 0xFEFF
	}))
	if match == nil {
		return false
	}
	version, err := strconv.Atoi(match[1])
	return err != nil || version > 1
}

// classicHeader makes the entry a Classic header starts from its descriptors, decoded. The first
// descriptor names the entry: an alias, such as `alias@npm:real@^1.0.0`, names the package it
// resolves to (classicRealName), and classicName reads the others for an alias. A header whose
// first descriptor has no name yields an entry with none, which is dropped and counted when it
// closes. Classic's parse.js assigns the entry to each descriptor as a key, and
// Classic records no declarations, so the keys use no name budget and have their own cap,
// counted in classicKeys. keys may hold fewer than the header's count descriptors, which leaves the
// entry's keys partial.
func classicHeader(keys []string, count int, classicKeys *int) *yarnEntry {
	entry := &yarnEntry{keysPartial: len(keys) < count}
	if name, spec, ok := splitDescriptor(keys[0]); ok {
		entry.name, entry.spec = classicRealName(name, spec), spec
	}
	for _, key := range keys {
		if *classicKeys >= maxYarnClassicKeys {
			entry.keysPartial = true
			break
		}
		*classicKeys++
		entry.keys = append(entry.keys, key)
	}
	return entry
}

// classicKeyList reads the keys at the start of a Classic line, joined by `, ` as stringify.js
// joins them, and returns the first, how many there are and the text after them, and appends each
// decoded to keys when it is not nil, up to the list's capacity, so a line whose keys are not kept
// allocates no list and a kept list does not grow. Only a key it appends is decoded, so the first
// is returned as classicString returns a key it does not decode, and a key it does not keep costs
// no allocation. npm is classicString's. A key is in the form classicString reads, and not empty,
// as Yarn 1's parser refuses an empty key.
func classicKeyList(text string, npm bool, keys *[]string) (first string, count int, after string, ok bool) {
	for {
		var key string
		key, text, ok = classicString(text, npm, keys != nil && len(*keys) < cap(*keys))
		if !ok || key == "" {
			return "", 0, "", false
		}
		if count == 0 {
			first = key
		}
		count++
		if keys != nil && len(*keys) < cap(*keys) {
			*keys = append(*keys, key)
		}
		var more bool
		if text, more = strings.CutPrefix(text, ", "); !more {
			return first, count, text, true
		}
	}
}

// classicScalarFields are the fields of an entry this table reads, which implodeEntry in
// src/lockfile/index.js at v1.22.22 writes as strings.
var classicScalarFields = map[string]bool{"name": true, "version": true, "resolved": true, "integrity": true}

// classicAssignsScalar reports whether any of the keys at the start of a block's line, which
// classicKeyList has read, is one of classicScalarFields. It reads them in place, with no list.
func classicAssignsScalar(text string) bool {
	for {
		key, rest, ok := classicString(text, false, false)
		if !ok {
			return false
		}
		if classicScalarFields[key] {
			return true
		}
		var more bool
		if text, more = strings.CutPrefix(rest, ", "); !more {
			return false
		}
	}
}

// classicValue reads a Classic field's value, the rest of its line, as stringify.js writes one:
// `true`, `false` or a whole number, which JSON.stringify writes for a boolean or a number, or a
// string as classicString reads it, and reports whether it is a string. The value is returned as
// written for a boolean or a number. npm, which writes only strings, is classicString's.
func classicValue(text string, npm bool) (value string, isString, ok bool) {
	if !npm && (text == "true" || text == "false" || classicNumberRe.MatchString(text)) {
		return text, false, true
	}
	value, rest, ok := classicString(text, npm, true)
	return value, true, ok && rest == ""
}

// classicNumberRe is a whole number as JSON.stringify writes one and Yarn 1's lexer reads it.
var classicNumberRe = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// classicString reads a key or a string value at the start of text and returns it decoded with
// the text after it. stringify.js writes a string bare when shouldWrapKey does not wrap it, so a
// bare one runs to a space, a colon or a comma, where Yarn 1's lexer ends it, and is one
// shouldWrapKey does not wrap. It writes any other with JSON.stringify, so a quoted one is exactly
// what JSON.stringify writes for a string shouldWrapKey wraps, and ends at the quote where Yarn
// 1's lexer ends it, which is not always where JSON ends it. A quoted string with an escape is
// decoded only when decode is set, and is otherwise returned as written between its quotes, which
// is empty only when the decoded string is and is no string a caller compares it with, a field
// name, so checking a key costs no allocation. When npm is set the string is one npm 7.0.0 to
// 9.0.0 write, always quoted, whether or not shouldWrapKey wraps it.
func classicString(text string, npm, decode bool) (value, rest string, ok bool) {
	if !strings.HasPrefix(text, `"`) {
		if npm {
			return "", "", false
		}
		end := strings.IndexAny(text, " :,")
		if end < 0 {
			end = len(text)
		}
		value = text[:end]
		return value, text[end:], value != "" && utf8.ValidString(value) && !classicWrapped(value)
	}
	// The lexer ends the string at a quote whose previous byte is not a backslash, or is one
	// after another backslash.
	end := 1
	for end < len(text) && (text[end] != '"' || text[end-1] == '\\' && (end < 2 || text[end-2] != '\\')) {
		end++
	}
	if end == len(text) {
		return "", "", false
	}
	quoted := text[:end+1]
	// A string with no backslash and no control character is its own text, which JSON.stringify
	// writes as it is, so only one with an escape is decoded and written again to compare.
	value = quoted[1:end]
	plain := utf8.ValidString(value) && strings.IndexFunc(value, func(char rune) bool {
		return char < 0x20 || char == '\\'
	}) < 0
	if plain {
		return value, text[end+1:], npm || classicWrapped(value)
	}
	var decoded *strings.Builder
	if decode {
		decoded = &strings.Builder{}
		decoded.Grow(len(value))
	}
	wrapped, valid := classicUnescape(value, decoded)
	if !valid {
		return "", "", false
	}
	if decode {
		value = decoded.String()
	}
	return value, text[end+1:], npm || wrapped
}

// classicUnescape reads the text between a quoted string's quotes as JSON.parse decodes it, and
// reports whether JSON.stringify writes the decoded string as the same text, and whether
// classicWrapped holds for the decoded string. It writes the decoded string to into when it is not
// nil, and otherwise allocates nothing. JSON.stringify writes valid UTF-8 as itself, a quote and a
// backslash escaped, a backspace, form feed, line feed, carriage return and tab as their short
// escapes, and any other character below U+0020 as `\u00xx` in lowercase, so any other escape,
// such as `\/` or `\u0041`, a raw control character and a byte that is not UTF-8 are written
// otherwise, and the text is refused.
func classicUnescape(text string, into *strings.Builder) (wrapped, ok bool) {
	// No escape decodes to a letter, so the decoded string starts with `true` or `false` only
	// when the text does.
	wrapped = strings.HasPrefix(text, "true") || strings.HasPrefix(text, "false")
	for index := 0; index < len(text); {
		char, size := utf8.DecodeRuneInString(text[index:])
		if char == utf8.RuneError && size == 1 || char < 0x20 || char == '"' {
			return false, false
		}
		if char == '\\' {
			if index+1 == len(text) {
				return false, false
			}
			size = 2
			switch text[index+1] {
			case '"', '\\':
				char = rune(text[index+1])
			case 'b':
				char = '\b'
			case 'f':
				char = '\f'
			case 'n':
				char = '\n'
			case 'r':
				char = '\r'
			case 't':
				char = '\t'
			case 'u':
				const lowerHex = "0123456789abcdef"
				if index+6 > len(text) || text[index+2:index+4] != "00" {
					return false, false
				}
				high := strings.IndexByte(lowerHex, text[index+4])
				low := strings.IndexByte(lowerHex, text[index+5])
				char, size = rune(high<<4|low), 6
				if high < 0 || low < 0 || char >= 0x20 || strings.ContainsRune("\b\f\n\r\t", char) {
					return false, false
				}
			default:
				return false, false
			}
		}
		if index == 0 && (char > 0x7f || !asciiLetter(byte(char))) ||
			strings.ContainsRune(":\\\",[]", char) || jsSpace(char) {
			wrapped = true
		}
		if into != nil {
			into.WriteRune(char)
		}
		index += size
	}
	return wrapped, true
}

// classicWrapped is shouldWrapKey in stringify.js at v1.22.22: a string that starts with `true` or
// `false`, has a colon, white space as JavaScript's `\s` matches it, a backslash, a quote, a comma
// or a square bracket, or does not start with an ASCII letter.
func classicWrapped(text string) bool {
	if text == "" || strings.HasPrefix(text, "true") || strings.HasPrefix(text, "false") ||
		!asciiLetter(text[0]) {
		return true
	}
	return strings.IndexFunc(text, func(char rune) bool {
		return strings.ContainsRune(":\\\",[]", char) || jsSpace(char)
	}) >= 0
}

// jsSpace reports whether JavaScript's `\s` matches a character: the white space and line
// terminators of ECMAScript, which are the ASCII tab, line feed, vertical tab, form feed, carriage
// return and space, and U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, U+3000
// and U+FEFF.
func jsSpace(char rune) bool {
	switch {
	case char >= '\t' && char <= '\r', char == ' ', char == 0xA0, char == 0x1680,
		char >= 0x2000 && char <= 0x200A, char == 0x2028, char == 0x2029, char == 0x202F,
		char == 0x205F, char == 0x3000, char == 0xFEFF:
		return true
	}
	return false
}

// asciiLetter reports whether char is an ASCII letter.
func asciiLetter(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

// asciiDigit reports whether char is an ASCII digit.
func asciiDigit(char byte) bool {
	return char >= '0' && char <= '9'
}
