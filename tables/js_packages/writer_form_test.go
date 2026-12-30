package js_packages

import (
	"strconv"
	"strings"
	"testing"
)

// TestBunReaderFormsAreNotModeled: Bun's JSON reader reads forms JSON refuses, which no Bun writer
// emits, so a bun.lock with one is not modeled, at its line, rather than malformed. A file Bun's
// reader refuses, with none of them, stays malformed.
func TestBunReaderFormsAreNotModeled(t *testing.T) {
	lock := func(form string) string {
		return "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\"\": {\"name\": \"app\"}},\n  " + form + "\n}\n"
	}
	packages := `"packages": {"a": ["a@1.0.0", "", {}, ""]}`
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a single-quoted key":       {lock(`'packages': {}`), 4},
		"a single-quoted value":     {lock(`"packages": {"a": ['a@1.0.0', "", {}, ""]}`), 4},
		"an escaped literal":        {lock(`"packages": {"a": ["a@1.0.0", "", {"bundled": \u0074rue}, ""]}`), 4},
		"a vertical tab":            {lock("\v" + packages), 4},
		"a form feed":               {lock("\f" + packages), 4},
		"a no-break space":          {lock("\u00a0" + packages), 4},
		"an ideographic space":      {lock("\u3000" + packages), 4},
		"a line separator":          {lock("\u2028" + packages), 4},
		"a byte order mark inside":  {lock("\ufeff" + packages), 4},
		"a \\v escape":              {lock(`"packages": {"a": ["a@1.0.0", "\v", {}, ""]}`), 4},
		"a \\x escape":              {lock(`"packages": {"a": ["a@1.0.0", "\x41", {}, ""]}`), 4},
		"a \\8 escape":              {lock(`"packages": {"a": ["a@1.0.0", "\8", {}, ""]}`), 4},
		"a hexadecimal number":      {lock(`"configVersion": 0x1, ` + packages), 4},
		"an octal number":           {lock(`"configVersion": 0o1, ` + packages), 4},
		"a binary number":           {lock(`"configVersion": 0b1, ` + packages), 4},
		"a leading zero":            {lock(`"configVersion": 01, ` + packages), 4},
		"an underscore":             {lock(`"configVersion": 1_0, ` + packages), 4},
		"no digit before the point": {lock(`"configVersion": .5, ` + packages), 4},
		"no digit after the point":  {lock(`"configVersion": 1., ` + packages), 4},
		"a space after the minus":   {lock(`"configVersion": - 1, ` + packages), 4},
		"text after the top level":  {lock(packages) + "x", 6},
		"a second closing brace":    {lock(packages) + "}", 6},
	} {
		if result := parseBun([]byte(testCase.data)); !unmodeled(result) || result.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want not modeled at line %d", name, result, testCase.line)
		}
	}
	for name, data := range map[string]string{
		"a comma with no value":     lock(`"packages": {,}`),
		"a cut string":              lock(`"packages": {"a`),
		"a missing colon":           lock(`"packages" {}`),
		"a number Bun refuses":      lock(`"configVersion": 1abc, ` + packages),
		"an unterminated comment":   lock(`/* ` + packages),
		"a control character":       lock("\"packages\": {\"a\x01\": []}"),
		"a single-quoted top level": `'lockfileVersion'`,
	} {
		if result := parseBun([]byte(data)); !result.Malformed || result.FormUnmodeled {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
}

// TestBunWriterFormsAreRead: a bun.lock in the forms Bun's writers emit is read: a trailing comma
// after the last member of a multi-line object, CRLF line breaks, the escapes Bun writes, in either
// case, `trustedDependencies` as an empty array, which Bun 1.4.4 writes, and a version 0 file's own
// forms. A key out of Bun's order, a key it does not write, an escape it does not write, a field a
// later release adds in a version 0 file, an integrity after a tarball's metadata in a version 0
// file, a registry entry without its four elements and a flag written false are not modeled, at
// their lines.
func TestBunWriterFormsAreRead(t *testing.T) {
	for name, data := range map[string]string{
		"trailing commas": "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"app\",\n    },\n  },\n" +
			"  \"packages\": {\n    \"a\": [\"a@1.0.0\", \"\", {}, \"\"],\n  },\n}\n",
		"CRLF line breaks": "{\r\n  \"lockfileVersion\": 1,\r\n  \"workspaces\": {\"\": {\"name\": \"app\"}},\r\n" +
			"  \"packages\": {\"a\": [\"a@1.0.0\", \"\", {}, \"\"]}\r\n}\r\n",
		"escapes": `{"lockfileVersion": 1, "workspaces": {"": {"name": "a\u001Fb\u001fc\u2028\"\\\t"}},
		  "packages": {"a": ["a@1.0.0", "", {}, ""]}}`,
		"an empty trustedDependencies": `{"lockfileVersion": 1, "configVersion": 1, "workspaces": {"": {}},
		  "trustedDependencies": [], "packages": {"a": ["a@1.0.0", "", {}, ""]}}`,
		"version 0": `{"lockfileVersion": 0, "workspaces": {"": {}}, "trustedDependencies": ["a"],
		  "packages": {"a": ["a@1.0.0", "", {"os": ["darwin", "linux"], "cpu": "arm64", "bin": {"a": "a.js"}}, ""],
		  "t": ["t@https://example.com/t.tgz", {}]}}`,
		"metadata in order": `{"lockfileVersion": 2, "workspaces": {"": {}},
		  "packages": {"a": ["a@1.0.0", "", {"dependencies": {"b": "1"}, "optionalPeers": ["c"], "bundled": true, "os": "!win32",
		  "libc": "glibc", "hasInstallScript": true, "binDir": "bin"}, ""], "b": ["b@1.0.0", "", {}, ""],
		  "t": ["t@https://example.com/t.tgz", {}, "` + integrityA + `"]}}`,
	} {
		result := parseBun([]byte(data))
		if result.Malformed || result.FormUnmodeled || len(result.Entries) == 0 {
			t.Errorf("%s: %+v, want read", name, result)
		}
	}
	entry := func(lockfileVersion, row string) string {
		return `{"lockfileVersion": ` + lockfileVersion + `, "workspaces": {"": {}}, "packages": {` + "\n" + row + `}}`
	}
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"packages before workspaces":                {"{\"lockfileVersion\": 1,\n\"packages\": {},\n\"workspaces\": {\"\": {}}}", 3},
		"an unknown top-level key":                  {"{\"lockfileVersion\": 1, \"workspaces\": {\"\": {}},\n\"extra\": 1, \"packages\": {}}", 2},
		"metadata out of order":                     {entry("1", `"a": ["a@1.0.0", "", {"bin": "a.js", "os": "darwin"}, ""]`), 2},
		"an escaped slash":                          {entry("1", `"a": ["a@1.0.0", "https:\/\/r.example.com\/", {}, ""]`), 2},
		"a letter escaped":                          {entry("1", `"a": ["\u0061@1.0.0", "", {}, ""]`), 2},
		"a surrogate escaped":                       {entry("1", `"a": ["a@1.0.0", "", {"os": "\ud83d\ude00"}, ""]`), 2},
		"configVersion at version 0":                {"{\"lockfileVersion\": 0,\n\"configVersion\": 1, \"workspaces\": {\"\": {}}, \"packages\": {}}", 2},
		"an integrity after a tarball at version 0": {entry("0", `"t": ["t@https://example.com/t.tgz", {}, "`+integrityA+`"]`), 2},
		"a registry entry of two elements":          {entry("2", `"a": ["a@1.0.0", {}]`), 2},
		"a flag written false":                      {entry("2", `"a": ["a@1.0.0", "", {"bundled": false}, ""]`), 2},
		"a list written empty":                      {entry("2", `"a": ["a@1.0.0", "", {"os": []}, ""]`), 2},
	} {
		if result := parseBun([]byte(testCase.data)); !unmodeled(result) || result.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want not modeled at line %d", name, result, testCase.line)
		}
	}
}

// TestNPMWriterFormsAreRead: an npm lockfile is read in the forms JSON.stringify and arborist
// write, in any key order and indentation, with control characters and lone surrogates escaped in
// lower case, any other key with any JSON value in the forms JavaScript writes, `resolved` false
// or null in version 1, a link as `{resolved, link}` and a patch record at version 4. Any other
// form is not modeled at its line, after the version is checked.
func TestNPMWriterFormsAreRead(t *testing.T) {
	lock := func(version, entry string) string {
		return "{\"lockfileVersion\": " + version + ",\n\"packages\": {\n\"node_modules/a\": " + entry + "}}"
	}
	for name, data := range map[string]string{
		"keys in any order":             lock("3", `{"integrity": "`+integrityA+`", "version": "1.0.0", "dev": true}`),
		"a control character escaped":   lock("3", `{"version": "1.0.0", "description": "\u001f\n"}`),
		"a lone surrogate escaped":      lock("3", `{"version": "1.0.0", "description": "\ud800 \udfff"}`),
		"another key with any value":    lock("3", `{"version": "1.0.0", "funding": [{"url": "u", "n": 1.5e-7}, null, true, 1e+21]}`),
		"another top-level key":         "{\"lockfileVersion\": 3, \"x\": {\"y\": [1, -2, 0.5, 123456789012345680000]}, \"packages\": {\"node_modules/a\": {\"version\": \"1.0.0\"}}}",
		"a patch record at version 4":   lock("4", `{"version": "1.0.0", "patched": {"path": "p", "integrity": "i"}}`),
		"a link":                        `{"lockfileVersion": 3, "packages": {"node_modules/a": {"resolved": "../a", "link": true}, "../a": {"name": "a", "version": "1.0.0"}}}`,
		"version 1, resolved false":     `{"lockfileVersion": 1, "requires": true, "dependencies": {"a": {"version": "1.0.0", "resolved": false, "requires": {"b": "^1.0.0"}}}}`,
		"version 1, resolved null":      `{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "resolved": null, "bundled": true}}}`,
		"version 2, both maps":          `{"lockfileVersion": 2, "packages": {"node_modules/a": {"version": "1.0.0"}}, "dependencies": {"a": {"version": "1.0.0"}}}`,
		"no version, dependencies only": `{"name": "app", "dependencies": {"a": {"version": "1.0.0"}}}`,
	} {
		if result := parseNPM([]byte(data)); result.FormUnmodeled || result.Malformed || len(result.Entries) == 0 {
			t.Errorf("%s: %+v, want read", name, result)
		}
	}
	hidden := "{\"name\": \"app\", \"lockfileVersion\": 3, \"requires\": true, \"packages\": {\"node_modules/a\": {\"version\": \"1.0.0\", \"patched\": {\"path\": \"p\"}}}}"
	if result := parseNPMHidden([]byte(hidden)); result.FormUnmodeled || result.Malformed || len(result.Entries) != 1 {
		t.Errorf("the hidden lockfile: %+v, want read", result)
	}
	for name, test := range map[string]struct {
		data string
		line int
	}{
		"an escaped slash":                      {lock("3", `{"version": "1.0.0", "resolved": "https:\/\/r.example.com\/a.tgz"}`), 3},
		"an escaped letter":                     {lock("3", `{"version": "\u0031.0.0"}`), 3},
		"an upper-case escape":                  {lock("3", `{"version": "1.0.0", "description": "\u001F"}`), 3},
		"a surrogate pair escaped":              {lock("3", `{"version": "1.0.0", "description": "\ud83d\ude00"}`), 3},
		"an upper-case lone surrogate":          {lock("3", `{"version": "1.0.0", "description": "\uD800"}`), 3},
		"U+FFFD escaped":                        {lock("3", `{"version": "1.0.0", "description": "\ufffd"}`), 3},
		"requires false":                        {"{\"lockfileVersion\": 3,\n\"requires\": false, \"packages\": {}}", 2},
		"a name that is zero":                   {"{\"lockfileVersion\": 3,\n\"name\": 0, \"packages\": {}}", 2},
		"a version that is false":               {"{\"lockfileVersion\": 3,\n\"version\": false, \"packages\": {}}", 2},
		"a version that is null":                {"{\"lockfileVersion\": 3,\n\"version\": null, \"packages\": {}}", 2},
		"an exponent JavaScript does not write": {"{\"lockfileVersion\": 3,\n\"x\": 1e2, \"packages\": {}}", 2},
		"minus zero":                            {"{\"lockfileVersion\": 3,\n\"x\": -0, \"packages\": {}}", 2},
		"a trailing zero":                       {"{\"lockfileVersion\": 3,\n\"x\": 1.50, \"packages\": {}}", 2},
		"an upper-case exponent":                {"{\"lockfileVersion\": 3,\n\"x\": 1E+21, \"packages\": {}}", 2},
		"a flag written false":                  {lock("3", `{"version": "1.0.0", "dev": false}`), 3},
		"a version that is an empty object":     {lock("3", `{"version": {}}`), 3},
		"a range that is a number":              {lock("3", `{"version": "1.0.0", "dependencies": {"b": 1}}`), 3},
		"an empty name the project declares":    {"{\"lockfileVersion\": 3,\n\"packages\": {\n\"\": {\"dependencies\": {\"\": \"1.0.0\"}}}}", 3},
		"a link with a version":                 {lock("3", `{"resolved": "../a", "link": true, "version": "1.0.0"}`), 3},
		"a patch record at version 3":           {lock("3", `{"version": "1.0.0", "patched": {"path": "p"}}`), 3},
		"version 3 with dependencies":           {"{\"lockfileVersion\": 3, \"packages\": {},\n\"dependencies\": {}}", 2},
		"a repeated key":                        {lock("3", "{\"version\": \"1.0.0\",\n\"version\": \"1.0.0\"}"), 4},
		"a byte order mark":                     {"\ufeff" + lock("3", `{"version": "1.0.0"}`), 1},
	} {
		if result := parseNPM([]byte(test.data)); result.Malformed || !result.FormUnmodeled || len(result.Entries) != 0 ||
			result.ErrorLine != test.line {
			t.Errorf("%s: %+v, want not modeled at line %d", name, result, test.line)
		}
	}
	if result := parseNPMHidden([]byte("{\"lockfileVersion\": 3, \"packages\": {\n\"\": {}}}")); !result.FormUnmodeled || result.ErrorLine != 2 {
		t.Errorf("the hidden lockfile with a project entry: %+v, want not modeled at line 2", result)
	}
	if result := parseNPM([]byte("{\"lockfileVersion\": 5,\n\"x\": 1e2}")); !result.Unsupported {
		t.Errorf("an unsupported version in another form: %+v, want unsupported", result)
	}
}

// TestFormKeysAreBounded: the form check keeps the keys of the first maxRecordsPerFile members of
// each open object, and maxFormKeys in all, which no writer's nesting comes near, so a file with
// more keys open at once is not modeled and one with fewer is read.
func TestFormKeysAreBounded(t *testing.T) {
	nested := func(levels int) string {
		var data strings.Builder
		for range levels {
			data.WriteString("{")
			for index := range maxRecordsPerFile {
				data.WriteString(`"k` + strconv.Itoa(index) + `":0,`)
			}
			data.WriteString(`"z":`)
		}
		data.WriteString("0" + strings.Repeat("}", levels))
		return `{"lockfileVersion": 3, "x": ` + data.String() + `, "packages": {"node_modules/a": {"version": "1.0.0"}}}`
	}
	if result := parseNPM([]byte(nested(2))); result.FormUnmodeled || len(result.Entries) != 1 {
		t.Errorf("two levels of keys: %+v, want read", result)
	}
	if result := parseNPM([]byte(nested(3))); !unmodeled(result) || result.ErrorLine != 1 {
		t.Errorf("three levels of keys: %+v, want not modeled at line 1", result)
	}
}
