package devclients

// StripJSONC removes // line comments and /* */ block comments from a JSON-with-comments
// document, the format the VS Code family writes mcp.json and .code-workspace files in. The stripper is string-aware: it does not touch sequences that appear inside
// double-quoted strings, so values like "https://example.com" or "// note" survive.
//
// Trailing commas are removed too. They are not rare: the VS Code family documents its files
// as JSON-with-comments and accepts them, so a file a user edited in the editor that wrote it
// can be valid to that editor, and encoding/json refuses a trailing comma.
//
// It does not support single-quoted strings, which JSONC does not either.
//
// A block comment's line breaks are kept, so a line in the output is the same line in the input
// and a syntax error found in the output is reported at its line in the file.
//
// Returns terminated=false when a block comment was opened and never closed. Such a file is
// malformed, and the stripped prefix in front of the opener can still be valid JSON on its own,
// so silently returning it would report a truncated file as a clean one. The caller turns a
// false here into a parse warning.
//
// Two passes over the input, one allocation: comments are removed into a new buffer, then
// trailing commas are compacted within that same buffer.
func StripJSONC(in []byte) (out []byte, terminated bool) {
	out = make([]byte, 0, len(in))
	inString := false
	escape := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			out = append(out, c)
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(in) {
			next := in[i+1]
			if next == '/' {
				i += 2
				for i < len(in) && in[i] != '\n' {
					i++
				}
				if i < len(in) {
					out = append(out, '\n')
				}
				continue
			}
			if next == '*' {
				// Leave a separator behind, the same way the // branch above preserves its
				// newline, so two tokens either side of a comment cannot fuse into one.
				out = append(out, ' ')
				i += 2
				closed := false
				// Scan forward to the closing */, keeping each line break.
				for i+1 < len(in) {
					if in[i] == '*' && in[i+1] == '/' {
						closed = true
						break
					}
					if in[i] == '\n' {
						out = append(out, '\n')
					}
					i++
				}
				if !closed {
					return out, false
				}
				i++
				continue
			}
		}
		out = append(out, c)
	}
	return compactTrailingCommas(out), true
}

// compactTrailingCommas removes a comma that is followed, ignoring whitespace, by the close
// of the object or array it sits in. Run after comment removal, so only whitespace can
// separate the comma from its closer.
//
// Rewrites buf in place and returns the shortened slice. Removal only ever shrinks, so a
// write index trailing the read index is safe, and it keeps the whole stripper to a single
// allocation. Only ever called with the buffer StripJSONC just allocated, which nothing
// else holds a reference to.
//
// String-aware for the same reason the comment stripper is: a comma inside a value such as
// "a,}" is data, and dropping it would corrupt the file.
func compactTrailingCommas(buf []byte) []byte {
	in := buf
	out := buf[:0]
	inString, escape := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			out = append(out, c)
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' && closesNext(in[i+1:]) {
			continue // trailing: drop it and keep the whitespace that follows
		}
		out = append(out, c)
	}
	return out
}

// closesNext reports whether the next non-whitespace byte closes an object or array.
func closesNext(rest []byte) bool {
	for _, c := range rest {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '}', ']':
			return true
		default:
			return false
		}
	}
	return false
}
