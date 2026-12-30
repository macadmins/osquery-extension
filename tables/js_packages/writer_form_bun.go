package js_packages

import (
	"bytes"
	"regexp"
	"unicode"
	"unicode/utf8"
)

// bunWriterForm returns the offset of the first place where data, a bun.lock that is valid JSON
// once its comments and trailing commas are removed, differs from what Bun's writer emits at
// lockfileVersion, or -1 when it does not. The forms are those of the writers of Bun 1.1.39 to
// 1.3.14 (bun.lock.zig) and 1.4.0 to 1.4.5 (bun.lock.rs at bun-v1.4.5):
//
//   - The top level has `lockfileVersion`, `configVersion`, `workspaces`, `trustedDependencies`,
//     `patchedDependencies`, `overrides`, `catalog`, `catalogs`, `packageExtensions` and `packages`,
//     in that order, `lockfileVersion`, `workspaces` and `packages` always and the others when the
//     project has them. `lockfileVersion` is an integer from 0 to 3 and `configVersion` 0 or 1.
//   - `workspaces` has the root, under the empty key, first, and one object per member under its
//     path. A workspace has `name`, `version`, `bin` or `binDir`, the dependency groups
//     `dependencies`, `devDependencies`, `optionalDependencies` and `peerDependencies`,
//     `optionalPeers` and `unresolved`, in that order. A member has a name, and the root has no
//     version or bin.
//   - Each `packages` value is an array whose first element is the identifier, `name@resolution`,
//     and whose other elements the resolution decides: `[id]` for a workspace member, `[id, {bin}]`
//     for the root, `[id, info]` for a `file:` or `link:` path, `[id, info, tag]` or `[id, info,
//     tag, integrity]` for a `git+` or `github:` source, `[id, info]` or `[id, info, integrity]` for
//     a tarball, and `[id, registry, info, integrity]` for a registry package.
//   - An info object has the four dependency groups, `optionalPeers`, `unresolved`, `bundled`,
//     `os`, `cpu`, `libc`, `hasInstallScript` and `bin` or `binDir`, in that order.
//   - A dependency group, `patchedDependencies`, `overrides`, `catalog`, a `packageExtensions`
//     entry and an `optionalPeers`, `unresolved`, `os`, `cpu` or extension list is written only
//     when it has a member. A flag is written only as `true`, no value is null or false, and a
//     number is only a version.
//   - No object repeats a key, and no key is empty but the root workspace's and a bin's name.
//
// Version 0, which Bun 1.1.39 to 1.1.45 write, writes a member's `[id, info]`, with its
// declarations, and none of the fields later releases add: `configVersion`, `catalog`, `catalogs`,
// `packageExtensions`, a workspace's `bin`, `unresolved`, `libc`, `hasInstallScript`, an override
// object, or an integrity after a tarball's info or a git source's tag. The order of the keys Bun
// sorts by name, and of `trustedDependencies` and `patchedDependencies`, which it writes in hash
// order, is not checked.
func bunWriterForm(data []byte, lockfileVersion int) int {
	form := bunForm{scan: newFormScan(data, true), v0: lockfileVersion == 0}
	if form.top() && form.scan.peek() != 0 {
		form.scan.fail(form.scan.index)
	}
	return form.scan.at
}

// bunForm reads the parts of a bun.lock, v0 for one at version 0.
type bunForm struct {
	scan *formScan
	v0   bool
}

// The places of the top-level keys in bunTopFields.
const (
	bunLockfileVersion = iota
	bunConfigVersion
	bunWorkspaces
	bunTrusted
	bunPatched
	bunOverrides
	bunCatalog
	bunCatalogs
	bunExtensions
	bunPackages
)

// The fixed sets of keys, in the order Bun's writer writes them.
var (
	bunTopFields = []formField{{names: []string{"lockfileVersion"}}, {names: []string{"configVersion"}, later: true},
		{names: []string{"workspaces"}}, {names: []string{"trustedDependencies"}},
		{names: []string{"patchedDependencies"}}, {names: []string{"overrides"}},
		{names: []string{"catalog"}, later: true}, {names: []string{"catalogs"}, later: true},
		{names: []string{"packageExtensions"}, later: true}, {names: []string{"packages"}}}
	bunGroupFields = []formField{{names: []string{"dependencies"}}, {names: []string{"devDependencies"}},
		{names: []string{"optionalDependencies"}}, {names: []string{"peerDependencies"}}}
	// bunWorkspaceFields are name, version and bin, then the groups and lists infos have.
	bunWorkspaceFields = append(append([]formField{{names: []string{"name"}}, {names: []string{"version"}},
		{names: []string{"bin", "binDir"}, later: true}}, bunGroupFields...),
		formField{names: []string{"optionalPeers"}}, formField{names: []string{"unresolved"}, later: true})
	bunInfoFields = append(append([]formField{}, bunGroupFields...),
		formField{names: []string{"optionalPeers"}}, formField{names: []string{"unresolved"}, later: true},
		formField{names: []string{"bundled"}}, formField{names: []string{"os"}}, formField{names: []string{"cpu"}},
		formField{names: []string{"libc"}, later: true}, formField{names: []string{"hasInstallScript"}, later: true},
		formField{names: []string{"bin", "binDir"}})
	bunRootInfoFields  = []formField{{names: []string{"bin", "binDir"}}}
	bunExtensionFields = []formField{{names: []string{"dependencies"}}, {names: []string{"peerDependencies"}},
		{names: []string{"optionalPeers"}}}
)

// fields reads an object of a fixed set of keys, as formScan.fields does, and refuses a key a
// later release adds in a version 0 file.
func (form bunForm) fields(order []formField, member func(name string, at int) bool) (count int, ok bool) {
	return form.scan.fields(order, func(place int, name string, at int) bool {
		if form.v0 && order[place].later {
			return form.scan.fail(at)
		}
		return member(name, at)
	})
}

func (form bunForm) top() bool {
	scan, start := form.scan, form.scan.index
	var seen [bunPackages + 1]bool
	_, ok := scan.fields(bunTopFields, func(place int, _ string, at int) bool {
		if form.v0 && bunTopFields[place].later {
			return scan.fail(at)
		}
		seen[place] = true
		switch place {
		case bunLockfileVersion:
			return scan.oneOf("0", "1", "2", "3")
		case bunConfigVersion:
			return scan.oneOf("0", "1")
		case bunWorkspaces:
			return form.workspaces()
		case bunTrusted:
			return scan.texts(false)
		case bunPatched, bunCatalog:
			return scan.textMap(true)
		case bunOverrides:
			return form.overrides()
		case bunCatalogs:
			// A named catalog may be empty, but `catalogs` is written only when there is one.
			catalogs := scan.index
			count, ok := scan.object(true, true, func([]byte, int) bool { return scan.textMap(false) })
			return ok && (count > 0 || scan.fail(catalogs))
		case bunExtensions:
			return form.extensions()
		}
		return form.packages()
	})
	return ok && (seen[bunLockfileVersion] && seen[bunWorkspaces] && seen[bunPackages] || scan.fail(start))
}

// workspaces reads `workspaces`: the root first, under the empty key, then the members under their
// paths, which are not empty.
func (form bunForm) workspaces() bool {
	scan := form.scan
	first := true
	_, ok := scan.object(true, false, func(key []byte, at int) bool {
		root := len(key) == 2
		if root != first {
			return scan.fail(at)
		}
		first = false
		return form.workspace(root)
	})
	return ok && (!first || scan.fail(scan.index))
}

// workspace reads one workspace, the root or a member.
func (form bunForm) workspace(root bool) bool {
	scan, start := form.scan, form.scan.index
	named := false
	_, ok := form.fields(bunWorkspaceFields, func(name string, at int) bool {
		switch name {
		case "name":
			named = true
			_, ok := scan.text()
			return ok
		case "version", "bin", "binDir":
			if root {
				return scan.fail(at)
			}
			if name == "bin" {
				return form.bin()
			}
			_, ok := scan.text()
			return ok
		case "optionalPeers", "unresolved":
			return scan.texts(true)
		}
		return scan.textMap(true)
	})
	return ok && (root || named || scan.fail(start))
}

// bin reads a `bin` value, a path or a map of names to paths. A bin map is written as the package
// has it, and an empty one as `{ }`.
func (form bunForm) bin() bool {
	scan := form.scan
	if scan.peek() == '"' {
		_, ok := scan.text()
		return ok
	}
	_, ok := scan.object(true, false, func([]byte, int) bool {
		_, ok := scan.text()
		return ok
	})
	return ok
}

// overrides reads `overrides`: a version per name, or from Bun 1.4.0 an object of scoped rules.
func (form bunForm) overrides() bool {
	scan, start := form.scan, form.scan.index
	count, ok := scan.object(true, true, func(_ []byte, at int) bool {
		if scan.peek() == '"' {
			_, ok := scan.text()
			return ok
		}
		return !form.v0 && scan.textMap(true) || scan.fail(at)
	})
	return ok && (count > 0 || scan.fail(start))
}

// extensions reads `packageExtensions`: per package, the names of the dependencies, peers and
// optional peers an extension added to it.
func (form bunForm) extensions() bool {
	scan, start := form.scan, form.scan.index
	count, ok := scan.object(true, true, func([]byte, int) bool {
		entry := scan.index
		added, ok := form.fields(bunExtensionFields, func(string, int) bool { return scan.texts(true) })
		return ok && (added > 0 || scan.fail(entry))
	})
	return ok && (count > 0 || scan.fail(start))
}

// packages reads `packages`. A key is a package's path in the tree, which is empty for a member
// whose name is empty, and bunKeyRe checks it.
func (form bunForm) packages() bool {
	_, ok := form.scan.object(true, false, func(key []byte, at int) bool {
		return (bunKeyRe.Match(key[1:len(key)-1]) || form.scan.fail(at)) && form.row()
	})
	return ok
}

// bunKeyRe matches a `packages` key as Bun's writer emits it: the names of the packages on the
// path from the project to the package, joined by `/`, with `./` before the path of a member that
// is not linked, or the empty key of a member whose name is empty. The writer joins the folder
// names of the trees above the package and its dependency's name (the `packages` loop in bun.lock.rs
// and the PkgPath iterator in Tree.rs at bun-v1.4.5), and each is a name in the npm name grammar,
// a scoped one's two segments included, as the table reads a declared name. Bun's reader walks up
// the key to bind each dependency of the entry, of every group, and refuses the file when the walk
// meets an `@` inside a segment or a scope with no name after it (find_resolution), which no key
// this matches has. A key with an escape, which no name needs, is not matched either.
var bunKeyRe = regexp.MustCompile(`^(?:(?:\./)?` + npmNamePattern + `(?:/` + npmNamePattern + `)*)?$`)

// bunRow is the kind of resolution a `packages` identifier names, which decides the other elements
// of its array.
type bunRow int

const (
	bunRowRegistry bunRow = iota
	bunRowWorkspace
	bunRowRoot
	bunRowPath
	bunRowGit
	bunRowTarball
	// bunRowEnding is a resolution that ends as a tarball's name, such as `1.0.0-x.tar`, which is a
	// registry version or a local tarball's path.
	bunRowEnding
)

// bunRowLayouts are the arrays Bun's writer writes for each kind, one letter per element: `s` for a
// string and `i` for an info object, or for the root's object of its bin. bunRowLayoutsV0 are
// those of version 0, before Bun 1.3.10 wrote an integrity last after a tarball's info or a git
// source's tag, and when a member's array also had its declarations.
var (
	bunRowLayouts = map[bunRow][]string{bunRowRegistry: {"ssis"}, bunRowWorkspace: {"s"}, bunRowRoot: {"si"},
		bunRowPath: {"si"}, bunRowGit: {"sis", "siss"}, bunRowTarball: {"si", "sis"},
		bunRowEnding: {"ssis", "si", "sis"}}
	bunRowLayoutsV0 = map[bunRow][]string{bunRowRegistry: {"ssis"}, bunRowWorkspace: {"si"}, bunRowRoot: {"si"},
		bunRowPath: {"si"}, bunRowGit: {"sis"}, bunRowTarball: {"si"}, bunRowEnding: {"ssis", "si"}}
)

// row reads one `packages` array.
func (form bunForm) row() bool {
	scan, start := form.scan, form.scan.index
	kind := bunRowRegistry
	var layout []byte
	var buffer [4]byte
	_, ok := scan.array(func(index int) bool {
		if index >= len(buffer) {
			return scan.fail(scan.index)
		}
		switch char := scan.peek(); {
		case char == '"':
			text, ok := scan.text()
			if ok && index == 0 {
				kind = bunRowKind(text)
			}
			layout = append(buffer[:index], 's')
			return ok
		case char == '{' && index > 0 && kind == bunRowRoot:
			layout = append(buffer[:index], 'i')
			_, ok := form.fields(bunRootInfoFields, func(name string, _ int) bool {
				if name == "bin" {
					return form.bin()
				}
				_, ok := scan.text()
				return ok
			})
			return ok
		case char == '{' && index > 0:
			layout = append(buffer[:index], 'i')
			return form.info()
		}
		return scan.fail(scan.index)
	})
	if !ok {
		return false
	}
	layouts := bunRowLayouts[kind]
	if form.v0 {
		layouts = bunRowLayoutsV0[kind]
	}
	for _, allowed := range layouts {
		if string(layout) == allowed {
			return true
		}
	}
	return scan.fail(start)
}

// bunRowKind returns the kind of resolution an identifier as written names: the root for
// `name@root:` and `@root:`, which Bun writes for a root with no name, and otherwise by the
// resolution after the name's `@`, as splitDescriptor splits it. No escape Bun writes stands for an
// `@`, a `:` or a `.`, so the identifier is read as written.
func bunRowKind(raw []byte) bunRow {
	identifier := raw[1 : len(raw)-1]
	if bytes.HasPrefix(identifier, []byte("@root:")) {
		return bunRowRoot
	}
	start := 0
	if bytes.HasPrefix(identifier, []byte("@")) {
		start = 1
	}
	at := bytes.IndexByte(identifier[start:], '@')
	if at < 0 {
		return bunRowRegistry
	}
	spec := identifier[start+at+1:]
	switch {
	case bytes.HasPrefix(spec, []byte("root:")):
		return bunRowRoot
	case bytes.HasPrefix(spec, []byte("workspace:")):
		return bunRowWorkspace
	case bytes.HasPrefix(spec, []byte("file:")), bytes.HasPrefix(spec, []byte("link:")):
		return bunRowPath
	case bytes.HasPrefix(spec, []byte("git+")), bytes.HasPrefix(spec, []byte("github:")):
		return bunRowGit
	case bytes.HasPrefix(spec, []byte("http://")), bytes.HasPrefix(spec, []byte("https://")):
		return bunRowTarball
	case bunTarballEnding(string(spec)):
		return bunRowEnding
	}
	return bunRowRegistry
}

// info reads a package's info object.
func (form bunForm) info() bool {
	scan := form.scan
	_, ok := form.fields(bunInfoFields, func(name string, _ int) bool {
		switch name {
		case "optionalPeers", "unresolved":
			return scan.texts(true)
		case "bundled", "hasInstallScript":
			return scan.literal("true")
		case "os", "cpu":
			if scan.peek() == '[' {
				return scan.texts(true)
			}
			_, ok := scan.text()
			return ok
		case "libc", "binDir":
			_, ok := scan.text()
			return ok
		case "bin":
			return form.bin()
		}
		return scan.textMap(true)
	})
	return ok
}

// bunReaderForm returns the offset of the first form in data, a bun.lock that JSON refuses once its
// comments and trailing commas are removed, that Bun's JSON reader reads and JSON does not, or -1.
// Bun reads a bun.lock with its package.json parser (ParsedJson::parse_package_json in
// parsers/json.rs and Parser in json_stage2.rs at bun-v1.4.5), which reads a string in single
// quotes, a literal written with a `\u` escape, such as `\u0074rue`, VT, FF, U+2028, U+2029,
// U+FEFF and each Unicode space separator, U+00A0 among them, as white space, the escapes `\v`,
// `\x` with two hexadecimal digits, `\8` and `\9` in a string, a number with a `0b`, `0o` or `0x`
// prefix, a leading zero, an `_` between two digits, no digit after its point or none before it, or
// white space or a comment after its minus sign, and the top-level object without whatever follows
// it. No Bun writer emits any of these, so a file with one is not modeled, whatever else Bun's
// reader refuses in it. A file whose top level is not an object, which Bun's reader refuses, and a
// block comment that does not close, which its indexer refuses, end the scan with -1.
func bunReaderForm(data []byte) int {
	depth, opened := 0, false
	for index := 0; index < len(data); {
		char := data[index]
		switch {
		case char == ' ' || char == '\t' || char == '\n' || char == '\r':
			index++
			continue
		case char == '/' && index+1 < len(data) && data[index+1] == '/':
			for index += 2; index < len(data) && data[index] != '\n' && !lineBreakNotFeed(data, index); index++ {
			}
			continue
		case char == '/' && index+1 < len(data) && data[index+1] == '*':
			end := bytes.Index(data[index+2:], []byte("*/"))
			if end < 0 {
				return -1
			}
			index += end + 4
			continue
		case opened && depth == 0, char == '\v', char == '\f':
			return index
		case char >= utf8.RuneSelf:
			decoded, width := utf8.DecodeRune(data[index:])
			if decoded == 0x2028 || decoded == 0x2029 || decoded == 0xFEFF || unicode.Is(unicode.Zs, decoded) {
				return index
			}
			index += width
			continue
		case !opened && char != '{':
			return -1
		case char == '\'', char == '\\':
			return index
		}
		switch {
		case char == '{' || char == '[':
			depth, opened = depth+1, true
			index++
		case char == '}' || char == ']':
			depth--
			index++
		case char == '"':
			escape, end := bunStringEscape(data, index)
			if escape >= 0 {
				return escape
			}
			index = end
		case char == '-' || char == '.' || char >= '0' && char <= '9':
			end := index
			for end < len(data) && bunTokenByte(data[end]) {
				end++
			}
			token := data[index:end]
			// A minus sign alone is followed by white space or a comment, before the number Bun
			// reads after it.
			if bytes.Equal(token, []byte("-")) && end < len(data) && bytes.IndexByte([]byte(" \t\n\r/"), data[end]) >= 0 ||
				!jsonNumberRe.Match(token) && bunNumberRe.Match(token) {
				return index
			}
			index = end
		case bunTokenByte(char):
			for index < len(data) && bunTokenByte(data[index]) {
				index++
			}
		default:
			index++
		}
	}
	return -1
}

// bunStringEscape reads the double-quoted string at start, and returns the offset of its first
// escape that Bun reads and JSON does not, or -1, and the offset after the string, or the end of
// data when it does not close.
func bunStringEscape(data []byte, start int) (escape, end int) {
	for index := start + 1; index < len(data); index++ {
		switch data[index] {
		case '"':
			return -1, index + 1
		case '\\':
			if index+1 >= len(data) {
				return -1, len(data)
			}
			switch data[index+1] {
			case 'v', '8', '9':
				return index, len(data)
			case 'x':
				if index+3 < len(data) && isHexDigit(data[index+2]) && isHexDigit(data[index+3]) {
					return index, len(data)
				}
			}
			index++
		}
	}
	return -1, len(data)
}

// isHexDigit reports whether char is a hexadecimal digit, in either case.
func isHexDigit(char byte) bool {
	return char >= '0' && char <= '9' || char|0x20 >= 'a' && char|0x20 <= 'f'
}

// bunTokenByte reports whether char continues a number or a word outside a string.
func bunTokenByte(char byte) bool {
	return char >= '0' && char <= '9' || char|0x20 >= 'a' && char|0x20 <= 'z' ||
		char == '_' || char == '$' || char == '.' || char == '+' || char == '-'
}

// jsonNumberRe matches a JSON number, and bunNumberRe a number Bun's reader reads (parse_number_text
// and parse_radix_number in json_stage2.rs at bun-v1.4.5): a `0b`, `0o` or `0x` prefix with an `_`
// only between two digits, a legacy octal or decimal integer with a leading zero, or a decimal with
// an `_` only between two digits, an optional point with or without digits after it, or a point
// with digits and none before it, and an optional exponent.
var (
	jsonNumberRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	bunNumberRe  = regexp.MustCompile(`^-?(0[bB][01](_?[01])*|0[oO][0-7](_?[0-7])*|0[xX][0-9a-fA-F](_?[0-9a-fA-F])*|` +
		`0[0-9]+|((0|[1-9](_?[0-9])*)(\.([0-9](_?[0-9])*)?)?|\.[0-9](_?[0-9])*)([eE][+-]?[0-9](_?[0-9])*)?)$`)
)
