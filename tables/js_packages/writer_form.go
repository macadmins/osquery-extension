package js_packages

import (
	"bytes"
	"hash/maphash"
	"unicode/utf8"
)

// formScan walks a JSON lockfile or a bun.lock that has been read as valid JSON, and finds the
// first place where it differs from what the package manager's writer emits, so a parser reads
// only those forms. Each reader consumes one value at index and reports false at the first
// difference, whose offset at keeps. White space between tokens is not checked, and nor is the order
// of the keys a writer sorts by name, as neither changes what JSON.parse or Bun's reader reads.
type formScan struct {
	data  []byte
	index int
	// at is the offset of the first form the writer does not emit, or -1.
	at int
	// bun reads a bun.lock: a comma may close an object or an array, as Bun's writer puts one after
	// the last member of a multi-line one, and an escape is one Bun's writer emits.
	bun bool
	// keys has the hash of each key read in an open object with the object's serial, and inserted
	// lists them in order, so an object's keys are deleted when it closes.
	seed     maphash.Seed
	keys     map[uint64]struct{}
	inserted []uint64
	serial   uint64
}

// maxFormKeys bounds the keys formScan keeps for the open objects of one file. Each object keeps at
// most maxRecordsPerFile, which covers every key a parser reads from it, and a file with more open
// at once is not one a writer emits: the writers nest at most one large map in another.
const maxFormKeys = 3 * maxRecordsPerFile

func newFormScan(data []byte, bun bool) *formScan {
	return &formScan{data: data, at: -1, bun: bun, seed: maphash.MakeSeed(), keys: make(map[uint64]struct{})}
}

// fail records offset as the first difference, unless one is recorded, and reports false.
func (scan *formScan) fail(offset int) bool {
	if scan.at < 0 {
		scan.at = offset
	}
	return false
}

// peek skips white space and returns the byte at index, or 0 at the end and at a comment, which
// neither writer emits and which it records as a difference.
func (scan *formScan) peek() byte {
	for ; scan.index < len(scan.data); scan.index++ {
		switch char := scan.data[scan.index]; char {
		case ' ', '\t', '\n', '\r':
		case '/':
			scan.fail(scan.index)
			return 0
		default:
			return char
		}
	}
	return 0
}

// next reads what follows the opening bracket or a member of a container: it reports more for
// another member, after the comma before it, and false at the closing bracket, which it consumes.
// The document is valid, so a member is followed by a comma or the closing bracket, and in a
// bun.lock a comma may come before the closing bracket.
func (scan *formScan) next(first bool, closing byte) (more, ok bool) {
	char := scan.peek()
	switch {
	case char == 0:
		return false, scan.fail(scan.index)
	case char == closing:
		scan.index++
		return false, true
	case first:
		return true, true
	}
	scan.index++
	if scan.bun && scan.peek() == closing {
		scan.index++
		return false, true
	}
	return true, scan.at < 0
}

// object reads an object, calling member with each key as written, its quotes included, and the
// offset the key starts at, with index at the key's value, which member must read. unique refuses
// a key that repeats one before it, and nonEmpty an empty key. It returns the number of members.
func (scan *formScan) object(unique, nonEmpty bool, member func(key []byte, at int) bool) (count int, ok bool) {
	if scan.peek() != '{' {
		return 0, scan.fail(scan.index)
	}
	scan.index++
	scan.serial++
	serial, mark := scan.serial, len(scan.inserted)
	defer scan.forget(mark)
	for first := true; ; first = false {
		more, ok := scan.next(first, '}')
		if !more || !ok {
			return count, ok
		}
		// The key, whose offset is where a difference in it is reported.
		scan.peek()
		at := scan.index
		key, ok := scan.text()
		switch {
		case !ok:
			return count, false
		case nonEmpty && len(key) == 2:
			return count, scan.fail(at)
		case unique && count < maxRecordsPerFile && !scan.firstKey(serial, key):
			return count, scan.fail(at)
		}
		// The colon after the key.
		scan.peek()
		scan.index++
		scan.peek()
		count++
		if !member(key, at) {
			return count, false
		}
	}
}

// forget deletes the keys kept after mark, those of an object that closed.
func (scan *formScan) forget(mark int) {
	for _, key := range scan.inserted[mark:] {
		delete(scan.keys, key)
	}
	scan.inserted = scan.inserted[:mark]
}

// firstKey keeps key under the object serial, and reports false when the object already has it or
// the open objects keep maxFormKeys keys.
func (scan *formScan) firstKey(serial uint64, key []byte) bool {
	entry := scan.keyHash(serial, key)
	if _, repeated := scan.keys[entry]; repeated || len(scan.inserted) >= maxFormKeys {
		return false
	}
	scan.keys[entry] = struct{}{}
	scan.inserted = append(scan.inserted, entry)
	return true
}

// keyHash hashes a key of the object serial as the key decodes, after the serial, so the two
// spellings of one key that Bun's writers emit, an escape with its digits in either case or U+2028
// escaped or not, are one key, and a key of another object is another. A key is hashed with no
// copy.
func (scan *formScan) keyHash(serial uint64, key []byte) uint64 {
	var hasher maphash.Hash
	hasher.SetSeed(scan.seed)
	var prefix [8]byte
	for place := range prefix {
		prefix[place] = byte(serial >> (8 * place))
	}
	_, _ = hasher.Write(prefix[:])
	inner := key[1 : len(key)-1]
	for len(inner) > 0 {
		run := bytes.IndexByte(inner, '\\')
		if run < 0 {
			_, _ = hasher.Write(inner)
			break
		}
		_, _ = hasher.Write(inner[:run])
		decoded, width := rune(shortEscapes[inner[run+1]]), 2
		if inner[run+1] == 'u' {
			decoded, width = rune(escapedUnit(inner, run)), 6
		}
		inner = inner[run+width:]
		if decoded >= 0xD800 && decoded <= 0xDFFF {
			// A lone surrogate, which npm writes escaped, has no UTF-8 form, and no UTF-8 text has
			// the byte 0xFF, so it is hashed apart from U+FFFD and from every other key.
			surrogate := [3]byte{0xFF, byte(decoded >> 8), byte(decoded)}
			_, _ = hasher.Write(surrogate[:])
			continue
		}
		var encoded [utf8.UTFMax]byte
		_, _ = hasher.Write(encoded[:utf8.EncodeRune(encoded[:], decoded)])
	}
	return hasher.Sum64()
}

// shortEscapes are the characters each two-character JSON escape stands for.
var shortEscapes = [256]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

// fields reads an object whose keys are one of a writer's fixed sets, written in the order of
// order, each at most once, and calls member with the place in order of each key read and the name
// it has there. Names that share a place, such as `bin` and `binDir`, are alternatives. A key
// outside order, or one at or before the place of the key before it, is a difference. It returns the
// number of members.
func (scan *formScan) fields(order []formField, member func(place int, name string, at int) bool) (count int, ok bool) {
	last := -1
	return scan.object(false, false, func(key []byte, at int) bool {
		place, name := fieldPlace(order, key)
		if place <= last {
			return scan.fail(at)
		}
		last = place
		return member(place, name, at)
	})
}

// formField is a key of a fixed set: its name, or the names that take one place as alternatives,
// and later for a key a version 0 bun.lock does not have.
type formField struct {
	names []string
	later bool
}

// fieldPlace returns the place in order of a key as written, and its name, or -1. A key with an
// escape has no place, as no writer escapes a field name.
func fieldPlace(order []formField, key []byte) (int, string) {
	name := key[1 : len(key)-1]
	for place, field := range order {
		for _, candidate := range field.names {
			if string(name) == candidate {
				return place, candidate
			}
		}
	}
	return -1, ""
}

// array reads an array, calling element with the index of each element, at its start.
func (scan *formScan) array(element func(index int) bool) (count int, ok bool) {
	if scan.peek() != '[' {
		return 0, scan.fail(scan.index)
	}
	scan.index++
	for first := true; ; first = false {
		more, ok := scan.next(first, ']')
		if !more || !ok {
			return count, ok
		}
		if !element(count) {
			return count, false
		}
		count++
	}
}

// texts reads an array of strings, and refuses an empty one when nonEmpty is set.
func (scan *formScan) texts(nonEmpty bool) bool {
	start := scan.index
	count, ok := scan.array(func(int) bool {
		_, ok := scan.text()
		return ok
	})
	return ok && (count > 0 || !nonEmpty || scan.fail(start))
}

// textMap reads an object of strings whose keys are not empty and do not repeat, and refuses an
// empty one when nonEmpty is set.
func (scan *formScan) textMap(nonEmpty bool) bool {
	start := scan.index
	count, ok := scan.object(true, true, func([]byte, int) bool {
		_, ok := scan.text()
		return ok
	})
	return ok && (count > 0 || !nonEmpty || scan.fail(start))
}

// literal reads the literal word, such as the `true` of a flag the writers write only when set.
func (scan *formScan) literal(word string) bool {
	if scan.peek() == 0 || !bytes.HasPrefix(scan.data[scan.index:], []byte(word)) {
		return scan.fail(scan.index)
	}
	scan.index += len(word)
	return true
}

// text reads a string and returns it as written, its quotes included. A string that does not start
// at index is a difference, and so is an escape the writer does not emit, as escape says.
func (scan *formScan) text() ([]byte, bool) {
	if scan.peek() != '"' {
		return nil, scan.fail(scan.index)
	}
	start := scan.index
	for index := start + 1; index < len(scan.data); index++ {
		switch scan.data[index] {
		case '"':
			scan.index = index + 1
			return scan.data[start:scan.index], true
		case '\\':
			width := scan.escape(index)
			if width == 0 {
				return nil, scan.fail(index)
			}
			index += width - 1
		}
	}
	return nil, scan.fail(start)
}

// escape returns the length of the escape at index when it is one the writer emits, and 0
// otherwise. JSON.stringify, which npm writes with, escapes `"`, `\`, the five control characters
// that have a short escape, and each other control character and each lone UTF-16 surrogate as
// `\u` and four digits in lower case (QuoteJSONString in ECMA-262), and writes a surrogate pair as
// its character. Bun's writers escape the same control characters, with the digits in upper case
// from 1.4.1 and in lower case at 1.4.0, and also U+2028, U+2029 and U+FEFF from 1.1.43, apart from
// some values at 1.4.0 (write_pre_quoted_string in bun_core/string/mod.rs at bun-v1.4.5). Neither
// escapes `/` or any other character.
func (scan *formScan) escape(index int) int {
	switch scan.data[index+1] {
	case '"', '\\', 'b', 'f', 'n', 'r', 't':
		return 2
	case 'u':
	default:
		return 0
	}
	unit := escapedUnit(scan.data, index)
	switch {
	case unit < 0, unit == '\b', unit == '\f', unit == '\n', unit == '\r', unit == '\t':
		return 0
	case unit < 0x20 && scan.bun:
		return 6
	case unit < 0x20:
		if digits := scan.data[index+4 : index+6]; bytes.ContainsAny(digits, "ABCDEF") {
			return 0
		}
		return 6
	case scan.bun && (unit == 0x2028 || unit == 0x2029 || unit == 0xFEFF):
		return 6
	case !scan.bun && unit >= 0xD800 && unit <= 0xDFFF:
		next := escapedUnit(scan.data, index+6)
		paired := unit <= 0xDBFF && next >= 0xDC00 && next <= 0xDFFF
		if paired || bytes.ContainsAny(scan.data[index+2:index+6], "ABCDEF") {
			return 0
		}
		return 6
	}
	return 0
}

// anyValue reads a value of any type in a form JSON.stringify writes: a string as text reads it, a
// number as number reads it, a literal, an array, or an object with no key twice. The file was
// checked for nesting past maxJSONDepth, which bounds the recursion.
func (scan *formScan) anyValue() bool {
	switch scan.peek() {
	case '"':
		_, ok := scan.text()
		return ok
	case '{':
		_, ok := scan.object(true, false, func([]byte, int) bool { return scan.anyValue() })
		return ok
	case '[':
		_, ok := scan.array(func(int) bool { return scan.anyValue() })
		return ok
	case 't':
		return scan.literal("true")
	case 'f':
		return scan.literal("false")
	case 'n':
		return scan.literal("null")
	}
	return scan.number()
}

// number reads a number in a form JavaScript's Number::toString writes, as number reads it.
func (scan *formScan) number() bool {
	start := scan.index
	end := scan.scalarEnd()
	scan.index = end
	if !jsNumberForm(scan.data[start:end]) {
		return scan.fail(start)
	}
	return true
}

// oneOf reads a number or literal written as one of words.
func (scan *formScan) oneOf(words ...string) bool {
	if scan.peek() == 0 {
		return scan.fail(scan.index)
	}
	start := scan.index
	end := scan.scalarEnd()
	for _, word := range words {
		if string(scan.data[start:end]) == word {
			scan.index = end
			return true
		}
	}
	return scan.fail(start)
}

// scalarEnd returns the end of the number or literal at index, which the document's validity
// bounds by a delimiter.
func (scan *formScan) scalarEnd() int {
	end := scan.index
	for end < len(scan.data) && bytes.IndexByte([]byte(" \t\n\r,]}/"), scan.data[end]) < 0 {
		end++
	}
	return end
}

// jsNumberForm reports whether text, a valid JSON number, is in a form JavaScript's
// Number::toString writes, as JSON.stringify writes a number: no minus zero, no leading zero in the
// integer part, a fraction with no trailing zero, at most 17 significant digits, plain notation
// below 1e21 and from 1e-6, and otherwise one digit, an optional fraction, `e`, a sign and the
// exponent. Whether the digits are the shortest that read back as the value is not checked.
func jsNumberForm(text []byte) bool {
	negative := len(text) > 0 && text[0] == '-'
	if negative {
		text = text[1:]
	}
	mantissa, exponent, scientific := bytes.Cut(text, []byte("e"))
	whole, fraction, fractional := bytes.Cut(mantissa, []byte("."))
	leading := len(whole) - len(bytes.TrimLeft(whole, "0"))
	zeros := 0
	if leading == len(whole) {
		zeros = len(fraction) - len(bytes.TrimLeft(fraction, "0"))
	}
	significant := len(whole) - leading + len(fraction) - zeros
	if !fractional && leading < len(whole) {
		// The zeros that end an integer, as in 123456789012345680000, are not significant digits.
		significant -= len(whole) - len(bytes.TrimRight(whole, "0"))
	}
	switch {
	case bytes.IndexByte(text, 'E') >= 0, significant > 17, len(whole) == 0, len(whole) > 1 && whole[0] == '0':
		return false
	case significant == 0:
		// Zero, which JavaScript writes as 0 whatever its sign.
		return !negative && string(text) == "0"
	case fractional && (len(fraction) == 0 || fraction[len(fraction)-1] == '0'):
		return false
	case !scientific:
		// Plain notation: below 1e21, and a fraction of a number below 1 has at most five zeros
		// before its first digit, from 1e-6.
		return len(whole) <= 21 && (whole[0] != '0' || zeros <= 5)
	}
	// Exponent notation: one digit that is not zero, an optional fraction, a sign and an exponent
	// with no leading zero, at least 21 or at most -7.
	if len(whole) != 1 || whole[0] == '0' || len(exponent) < 2 || exponent[1] == '0' {
		return false
	}
	digits := exponent[1:]
	switch exponent[0] {
	case '+':
		return len(digits) > 2 || len(digits) == 2 && (digits[0] > '2' || digits[0] == '2' && digits[1] >= '1')
	case '-':
		return len(digits) > 1 || digits[0] >= '7'
	}
	return false
}
