package js_packages

import "bytes"

// npmWriterForm returns the offset of the first place where data, a package-lock.json,
// npm-shrinkwrap.json or hidden lockfile read as valid JSON, differs from what npm's writer emits
// at lockfileVersion, 0 for none, or -1 when it does not. npm writes each file with JSON.stringify,
// npm 7 and later through json-stringify-nice (Shrinkwrap.toString in arborist's shrinkwrap.js at
// v12.2.3 and v11.6.4), npm 5 and 6 through stringify-package (lib/shrinkwrap.js at v6.14.18), so
// no object repeats a key, each string is escaped as JSON.stringify escapes it, and each number is
// written as JavaScript writes it. Its indentation, its line breaks and the order of its keys,
// which follow package.json's formatting and the collation of the locale, are not checked. The
// fields this table reads have the types npm writes:
//
//   - The top level's `name` and `version` are what npmCopiedForm reads, as npm copies them from
//     the project's package.json (#buildLegacyLockfile in shrinkwrap.js at v12.2.3), and
//     `requires` is true. A version 2 file has `packages`, and may have `dependencies`, a version
//     3 or 4 file and the hidden lockfile have `packages` only, and a version 1 file or one with
//     no version, as npm 2 to 6 write, has `dependencies` only. npm keeps any other top-level key
//     a loaded lockfile has.
//   - A `packages` entry is an object, its key, and a link's `resolved`, a path npmPlaceOf
//     reads, and the hidden lockfile has none under the empty key.
//     `integrity` is what npmCopiedForm reads and `resolved` what npmCopiedLocationForm reads,
//     as npm 7 to 10 copy a package's `_integrity` and `_resolved` from its package.json, which
//     read-package-json-fast keeps (the Node constructor in arborist's node.js and metaFromNode
//     in shrinkwrap.js at v10.9.4 and v7.24.2), and npm 11 and 12 keep such a value from a
//     lockfile they load (#loadNode in load-virtual.js at v12.2.3). `name` and `version` are what
//     npmCopiedForm reads,
//     as npm copies them from the package.json in the entry's directory, an installed package's
//     under node_modules included (metaFromNode in shrinkwrap.js at v12.2.3 and v11.6.4, and
//     `npm shrinkwrap` writes the tree it loads from node_modules). `dev`, `optional`,
//     `devOptional`, `peer`, `extraneous`, `link`, `inBundle` and `hasInstallScript` are true,
//     which is the only value npm writes for them. Each dependency map is what
//     npmDependencyMapForm reads outside node_modules, the project, a workspace member or a link
//     target, and what npmInstalledMapForm reads under node_modules.
//     `patched` is an object whose `path` and `integrity` are strings, which npm 12 writes only in
//     a version 4 file and in the version 3 hidden lockfile (Shrinkwrap.commit in shrinkwrap.js at
//     v12.2.3). A link is `{resolved, link}` and nothing else, its `resolved` a string (metaFromNode
//     in shrinkwrap.js at v12.2.3 and v11.6.4).
//   - A version 1 `dependencies` entry, at any level, is an object whose `from` is a string,
//     whose `version` and `integrity` are what npmCopiedForm reads, as npm 7 and later copy an
//     installed package's version from its package.json when JavaScript reads it as true
//     (`lock.version = node.version` in #buildLegacyLockfile in shrinkwrap.js at v12.2.3 and
//     v11.6.4) and copy `_integrity` as for `packages`, whose `resolved` is what
//     npmCopiedLocationForm reads, or false or null, as npm 6 writes for a package it read no
//     location for, whose flags, `bundled` among them, are true, whose `requires` maps
//     names to strings, the empty name included, as it lists the package's dependency edges, and
//     whose `dependencies` are entries of the same form.
//
// Every other value, such as `engines` or `license` that npm copies from a package's manifest, is
// any JSON value in the forms JSON.stringify writes.
func npmWriterForm(data []byte, lockfileVersion int64, hidden bool) int {
	scan := newFormScan(data, false)
	start, packages := 0, false
	_, ok := scan.object(true, false, func(key []byte, at int) bool {
		switch string(key[1 : len(key)-1]) {
		case "name", "version":
			return npmCopiedForm(scan, false)
		case "requires":
			return scan.literal("true")
		case "packages":
			packages = true
			return lockfileVersion >= 2 && npmPackagesForm(scan, lockfileVersion, hidden) || scan.fail(at)
		case "dependencies":
			return lockfileVersion < 3 && !hidden && npmLegacyForm(scan) || scan.fail(at)
		}
		return scan.anyValue()
	})
	switch {
	case !ok:
	case lockfileVersion >= 2 && !packages:
		scan.fail(start)
	case scan.peek() != 0:
		scan.fail(scan.index)
	}
	return scan.at
}

// npmPackagesForm reads a `packages` object.
func npmPackagesForm(scan *formScan, lockfileVersion int64, hidden bool) bool {
	patchable := lockfileVersion == 4 && !hidden || lockfileVersion == 3 && hidden
	_, ok := scan.object(true, false, func(key []byte, at int) bool {
		if hidden && len(key) == 2 || npmPlaceOf(key[1:len(key)-1]) == npmPlaceNever {
			return scan.fail(at)
		}
		outside := npmKeyOutside(key[1 : len(key)-1])
		start := scan.index
		link, resolved, copied, other := false, false, false, false
		var location []byte
		_, ok := scan.object(true, false, func(field []byte, _ int) bool {
			name := string(field[1 : len(field)-1])
			switch name {
			case "link":
				link = true
			case "resolved":
				resolved, copied = true, scan.peek() != '"'
			default:
				other = true
			}
			switch name {
			case "name", "version":
				// metaFieldFromPkg skips a version that is an empty object or array, and
				// metaFromNode writes a name of any type JavaScript reads as true.
				return npmCopiedForm(scan, name == "version")
			case "resolved":
				from := scan.index
				ok := npmCopiedLocationForm(scan)
				location = scan.data[from:scan.index]
				return ok
			case "integrity":
				return npmCopiedForm(scan, false)
			case "dev", "optional", "devOptional", "peer", "extraneous", "link", "inBundle", "hasInstallScript":
				return scan.literal("true")
			case "dependencies", "devDependencies", "optionalDependencies", "peerDependencies":
				if !outside {
					return npmInstalledMapForm(scan, name == "devDependencies")
				}
				return npmDependencyMapForm(scan, name == "devDependencies")
			case "patched":
				if !patchable {
					return scan.fail(scan.index)
				}
				_, ok := scan.object(true, false, func(member []byte, _ int) bool {
					if name := string(member[1 : len(member)-1]); name == "path" || name == "integrity" {
						_, ok := scan.text()
						return ok
					}
					return scan.anyValue()
				})
				return ok
			}
			return scan.anyValue()
		})
		return ok && (!link || resolved && !copied && !other &&
			(location[0] != '"' || npmPlaceOf(location[1:len(location)-1]) != npmPlaceNever) || scan.fail(start))
	})
	return ok
}

// npmPlace is where a path npm writes relative to the project is.
type npmPlace int

const (
	// npmPlaceNever is a path npm writes nowhere.
	npmPlaceNever npmPlace = iota
	// npmPlaceProject is the project's own directory, the empty path.
	npmPlaceProject
	// npmPlaceInside is a path in the project.
	npmPlaceInside
	// npmPlaceAbove is a path that starts with `..`.
	npmPlaceAbove
	// npmPlaceDrive is a path on another Windows drive, `D:/x`, or its root, `D:/`.
	npmPlaceDrive
	// npmPlaceShare is a path on another Windows share, `//server/share/x`, or its root,
	// `//server/share/`.
	npmPlaceShare
)

// npmPlaceOf reads where a `packages` key or a link's `resolved` is, as written without its quotes
// or decoded. npm writes both with Node's path.relative (relpath in arborist's relpath.js, from
// Shrinkwrap.commit and metaFromNode in shrinkwrap.js, at v12.2.3 and v11.6.4): empty for the
// project, and otherwise any `..` directories first and then names, with no `.`, no empty name and
// no slash at its end. On Windows a path on another drive or share is absolute, and only the root of
// one ends with a slash. relpath replaces every `\` with a `/` on every system, from npm 7 on, so
// npm writes none, which JSON.stringify would write as two, and it escapes neither `.` nor `/`.
// A name can have a `:`, as in `a:b`, `1:/x` or `D:x`, which path.posix.relative keeps, so only a
// letter, a `:` and a `/` start a drive's path. A directory named `D:` elsewhere than on Windows has
// that form too, and the file does not say which system wrote it, so it is read as the drive.
func npmPlaceOf[T string | []byte](written T) npmPlace {
	if len(written) == 0 {
		return npmPlaceProject
	}
	place, from := npmPlaceInside, 0
	switch {
	case len(written) > 2 && written[1] == ':' && written[2] == '/' &&
		written[0]|0x20 >= 'a' && written[0]|0x20 <= 'z':
		if place, from = npmPlaceDrive, 3; len(written) == from {
			return place
		}
	case len(written) > 1 && written[0] == '/' && written[1] == '/':
		place, from = npmPlaceShare, 2
	}
	climbing := place == npmPlaceInside
	for names := 1; ; names++ {
		end := from
		for ; end < len(written) && written[end] != '/'; end++ {
			if written[end] != '\\' {
				continue
			}
			// The character after a `\` is part of its escape, as the quote in `\"` is.
			if end++; end == len(written) || written[end] == '\\' {
				return npmPlaceNever
			}
		}
		last := end == len(written)
		switch size := end - from; {
		case size == 0:
			// Only a share's root, `//server/share/`, has nothing after a slash.
			if place == npmPlaceShare && names == 3 && last {
				return place
			}
			return npmPlaceNever
		case size == 1 && written[from] == '.':
			return npmPlaceNever
		case size == 2 && written[from] == '.' && written[from+1] == '.':
			if !climbing {
				return npmPlaceNever
			}
			place = npmPlaceAbove
		default:
			climbing = false
		}
		if last {
			if place == npmPlaceShare && names < 3 {
				return npmPlaceNever
			}
			return place
		}
		from = end + 1
	}
}

// npmKeyOutside reports whether a `packages` key as written, without its quotes, has no
// node_modules component, as underNodeModules reads the decoded key, without a copy of the key.
// JSON.stringify escapes no letter, `_` or `/`, so the key as written has the component exactly
// when the decoded one does.
func npmKeyOutside(key []byte) bool {
	for end := len(key); ; {
		position := bytes.LastIndex(key[:end], []byte(nodeModules))
		switch {
		case position < 0:
			return true
		case position == 0 || key[position-1] == '/':
			return false
		}
		end = position
	}
}

// npmCopiedForm reads a value npm copies from a package.json as it is there, which is any value
// JavaScript reads as true, as both metaFieldFromPkg and #buildLegacyLockfile in arborist's
// shrinkwrap.js at v12.2.3 test it for truth and none of the package.json reads before them
// (@npmcli/package-json 8.0.0's normalize steps and Node's syncNormalize) checks its type: a
// string, a number other than 0, true, an array or an object, one with a member when nonEmpty is
// set. A string is read as text reads it, and an empty one is taken too.
func npmCopiedForm(scan *formScan, nonEmpty bool) bool {
	char := scan.peek()
	start := scan.index
	switch {
	case char == '"':
		_, ok := scan.text()
		return ok
	case char == '{':
		count, ok := scan.object(true, false, func([]byte, int) bool { return scan.anyValue() })
		return ok && (count > 0 || !nonEmpty || scan.fail(start))
	case char == '[':
		count, ok := scan.array(func(int) bool { return scan.anyValue() })
		return ok && (count > 0 || !nonEmpty || scan.fail(start))
	case char == 't':
		return scan.literal("true")
	case char == '-' || char >= '0' && char <= '9':
		return scan.number() && (string(scan.data[start:scan.index]) != "0" || scan.fail(start))
	}
	return scan.fail(start)
}

// npmCopiedLocationForm reads a `resolved` npm copies from a package.json's `_resolved`: what
// npmCopiedForm reads, an empty object or array included, where an object has no `raw` member and
// not both `name` and `rawSpec`. arborist passes the value to npm-package-arg and keeps it as it
// is only when that throws, and npm-package-arg reads an object's `raw`, or its `name` and
// `rawSpec`, as a spec (consistentResolve in consistent-resolve.js at v10.9.4 and v12.2.3, and
// `npa` in npm-package-arg 12.0.2), so npm can write such an object as a string.
func npmCopiedLocationForm(scan *formScan) bool {
	if scan.peek() != '{' {
		return npmCopiedForm(scan, false)
	}
	start := scan.index
	spec, name, rawSpec := false, false, false
	_, ok := scan.object(true, false, func(key []byte, _ int) bool {
		switch string(key[1 : len(key)-1]) {
		case "raw":
			spec = true
		case "name":
			name = true
		case "rawSpec":
			rawSpec = true
		}
		return scan.anyValue()
	})
	return ok && (!spec && (!name || !rawSpec) || scan.fail(start))
}

// npmDependencyMapForm reads a dependency map: an object of strings, as npm writes one, or true or a
// number other than 0, which npm copies from a package.json as it is there (metaFieldFromPkg, and
// metaFromNode for a top node's devDependencies, in shrinkwrap.js at v12.2.3) and arborist reads
// as declaring no name (`Object.entries(deps || {})` in #loadDepType in node.js at v12.2.3). With
// dev set, an empty array is read too, as metaFromNode copies a top node's devDependencies when
// JavaScript reads them as true and metaFieldFromPkg skips an empty array in the other maps. A
// string or another array, which Object.entries reads as a name for each index, is a difference.
func npmDependencyMapForm(scan *formScan, dev bool) bool {
	char := scan.peek()
	start := scan.index
	switch {
	case char == '{':
		return scan.textMap(false)
	case char == '[' && dev:
		count, ok := scan.array(func(int) bool { return scan.anyValue() })
		return ok && (count == 0 || scan.fail(start))
	case char == 't':
		return scan.literal("true")
	case char == '-' || char >= '0' && char <= '9':
		return scan.number() && (string(scan.data[start:scan.index]) != "0" || scan.fail(start))
	}
	return scan.fail(start)
}

// npmInstalledMapForm reads a dependency map of an entry under node_modules, which this table
// does not read. npm copies it from the installed package's package.json as npmDependencyMapForm
// says (metaFieldFromPkg in shrinkwrap.js at v12.2.3 and v11.6.4), and arborist loads it with
// Object.entries and refuses a spec that is not a string (the Edge constructor in edge.js at
// v12.2.3 and v11.6.4), so beside what npmDependencyMapForm reads it is an object of strings with
// any keys, the empty one included, a string other than the empty one, which Object.entries reads
// as one name for each character, or a non-empty array of strings.
func npmInstalledMapForm(scan *formScan, dev bool) bool {
	char := scan.peek()
	start := scan.index
	switch char {
	case '{':
		return npmEdgeMap(scan)
	case '"':
		text, ok := scan.text()
		return ok && (len(text) > 2 || scan.fail(start))
	case '[':
		count, ok := scan.array(func(int) bool {
			_, ok := scan.text()
			return ok
		})
		return ok && (count > 0 || dev || scan.fail(start))
	}
	return npmDependencyMapForm(scan, dev)
}

// npmEdgeMap reads an object of strings whose keys do not repeat, the empty one included, as npm
// writes a package's dependency edges by name.
func npmEdgeMap(scan *formScan) bool {
	_, ok := scan.object(true, false, func([]byte, int) bool {
		_, ok := scan.text()
		return ok
	})
	return ok
}

// npmLegacyForm reads a version 1 `dependencies` object, at any level.
func npmLegacyForm(scan *formScan) bool {
	_, ok := scan.object(true, true, func([]byte, int) bool {
		_, ok := scan.object(true, false, func(field []byte, _ int) bool {
			switch string(field[1 : len(field)-1]) {
			case "version", "integrity":
				return npmCopiedForm(scan, false)
			case "from":
				_, ok := scan.text()
				return ok
			case "resolved":
				switch scan.peek() {
				case 'f':
					return scan.literal("false")
				case 'n':
					return scan.literal("null")
				}
				return npmCopiedLocationForm(scan)
			case "bundled", "dev", "optional", "devOptional", "peer", "extraneous":
				return scan.literal("true")
			case "requires":
				return npmEdgeMap(scan)
			case "dependencies":
				return npmLegacyForm(scan)
			}
			return scan.anyValue()
		})
		return ok
	})
	return ok
}
