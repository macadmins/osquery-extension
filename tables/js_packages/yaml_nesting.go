package js_packages

import "strings"

// yamlNesting follows the block mappings and sequences open at each content line of a YAML file,
// by column, as js-yaml 4.1.0 nests them (readBlockMapping, readBlockSequence and composeNode in
// lib/loader.js), so a line at a column no open collection takes is found. After each entry's
// value js-yaml refuses a next line deeper than the entry's collection, unless the value is
// still open ("bad indentation of a mapping entry" and "of a sequence entry"), a line at a
// sequence's column that is no item unless a mapping is open at that column too, a sequence item
// at a mapping's column unless it starts an empty key's value, a line between two open columns,
// and a line left of the root collection's column. It also refuses a line with no `:` at an open
// mapping's column, a `:` with no `? key` before it, a block collection after a tab on its line,
// and an implicit key's plain value that readBlockMapping does not end on its line. A plain scalar takes a deeper line in as more of
// its text, and js-yaml refuses the line only when it holds a `:` before white space or its end,
// which ends the scalar and is no entry of any open collection there. No lockfile or install
// record writer emits a multi-line plain scalar, so such a line is not modeled.
type yamlNesting struct {
	levels []yamlLevel
	// pending is the column of a node the last line left open, an empty key's, a bare `-` or a
	// bare explicit `:`, whose value may start on the next line, or -1. pendingKey is set when a
	// key or an explicit `:` opened it, whose value may be a sequence at its own column.
	pending    int
	pendingKey bool
	// closed is the column of the collection whose entry the last line gave a value that ends
	// on its line, or -1, and closedPlain is set when that value is a plain scalar.
	closed      int
	closedPlain bool
	// question is the column of the `? key` on the line before, or -1, the only column where
	// an explicit value's `:` may follow.
	question int
	// budget is the file's shared record budget, which pays one name for each sequence a line
	// opens after its first dash, as in `- - x`, which no writer emits. lost is set once a line
	// found it spent, after which the columns are no longer followed, every line is read, and
	// the file reads truncated.
	budget *recordBudget
	lost   bool
	// inner is the list shapeOf builds each line's inner collections in, reused from line to
	// line, since line copies them into levels and keeps no shape, so a file of short sequence
	// items allocates no list per line.
	inner []yamlLevel
}

// yamlLevel is one open block collection: its column, and whether it is a sequence.
type yamlLevel struct {
	column   int
	sequence bool
}

// yamlNestingVerdict is what yamlNesting.line finds of a line.
type yamlNestingVerdict uint8

const (
	yamlNestingRead yamlNestingVerdict = iota
	// yamlNestingRefused is a line js-yaml refuses, which pnpm-lock.yaml and .yarn-state.yml read as
	// not modeled.
	yamlNestingRefused
	// yamlNestingUnmodeled is a line js-yaml folds into a plain scalar above it.
	yamlNestingUnmodeled
	// yamlNestingMalformed is a refusal pnpm-lock.yaml reads as malformed, one of the few the
	// scanners model in full: a tab in indentation, an escape YAML does not define, or a key
	// repeated in a mapping the scanner reads. .yarn-state.yml reads a tab in indentation as not
	// modeled, because js-yaml 3.14.1, which Yarn 4.9.2 reads it with, accepts one.
	yamlNestingMalformed
)

func newYAMLNesting(budget *recordBudget) *yamlNesting {
	return &yamlNesting{pending: -1, closed: -1, question: -1, budget: budget}
}

// yamlLineShape is one content line as yamlNesting reads it. indent is the line's column. The
// line starts with a sequence item when dash is set, with an explicit value `:` when explicit is
// set, and otherwise with a key or a bare value. inner lists the columns of the collections that
// start later on the line, each a sequence or a compact mapping, such as the mapping at column 4
// in `  : os:` or at column 6 in `    - a: 1`. keyed is set when the line's last node is a key,
// and tail is the line's last value as written, "" when the line leaves it open. block is set
// for a block scalar's header, whose content lines are skipped before they reach yamlNesting.
// last is the column of the line's last node, a key or a sequence item. separated is set when
// the line's text holds a `:` before white space or its end, where readPlainScalar ends a plain
// scalar the line would otherwise continue. question is set for a `? key` line, and refused for
// a line js-yaml refuses whatever comes before it: an implicit key's plain value that holds a `:` before white space or
// starts with `-`, `?` or `:` before white space, which js-yaml reads only as a block
// collection, one an implicit key's line cannot start (allowCompact in readBlockMapping). spent
// is set for a line whose dashes the budget could not pay for, whose other fields are not read.
type yamlLineShape struct {
	indent            int
	dash, explicit    bool
	inner             []yamlLevel
	keyed, block      bool
	tail              string
	last              int
	separated         bool
	question, refused bool
	spent             bool
	// tabbed is set for a line with a tab before the last block collection it starts, part of
	// that collection's indentation, which js-yaml refuses (readBlockSequence and
	// readBlockMapping).
	tabbed bool
}

// line checks one content line against the collections open before it, and returns whether
// the line started a node inside the value the line before left open, which is when it may be
// the first line of a sequence there.
func (nesting *yamlNesting) line(shape yamlLineShape) (verdict yamlNestingVerdict, child bool) {
	if nesting.lost || shape.spent {
		nesting.lost = true
		return yamlNestingRead, false
	}
	column := shape.indent
	pending, pendingKey := nesting.pending, nesting.pendingKey
	closed, closedPlain := nesting.closed, nesting.closedPlain
	question := nesting.question
	nesting.pending, nesting.closed, nesting.question = -1, -1, -1
	entry := shape.dash || shape.explicit || shape.keyed || len(shape.inner) > 0
	// A line that starts with a flow collection may be a complex key, which the callers leave
	// unmodeled, so it is not refused as a line with no `:`.
	keyLike := entry || shape.tail != "" && (shape.tail[0] == '[' || shape.tail[0] == '{')
	// readBlockMapping refuses a `:` that no `? key` at its column comes before ("incomplete
	// explicit mapping pair"), and readBlockSequence and readBlockMapping refuse a block
	// collection after a tab on its line.
	// readPlainScalar reads a line deeper than a plain scalar's key as more of the scalar, a tab
	// and a dash on it included, so the tab is no collection's indentation there.
	insidePlain := closed >= 0 && column > closed && closedPlain && !shape.separated &&
		(pending < 0 || column <= pending)
	if shape.tabbed && !insidePlain {
		return yamlNestingMalformed, false
	}
	if shape.refused || shape.explicit && question != column {
		return yamlNestingRefused, false
	}
	if shape.question {
		nesting.question = column
	}
	indentless := false
	switch {
	case pending >= 0 && column > pending:
		child = true
	case pending >= 0 && column == pending && shape.dash && pendingKey:
		// composeNode reads a sequence at its key's column as the key's value in a block
		// mapping (indentStatus 0 in the block-out context).
		child, indentless = true, true
	case closed >= 0 && column > closed:
		if closedPlain && !shape.separated {
			return yamlNestingUnmodeled, false
		}
		return yamlNestingRefused, false
	}
	if !child {
		for len(nesting.levels) > 0 && nesting.levels[len(nesting.levels)-1].column > column {
			// A line left of the document's root collection ends it, and js-yaml refuses any
			// content after it with no document marker ("end of the stream or a document
			// separator is expected" in readDocument), so a second root is never opened.
			if len(nesting.levels) == 1 {
				return yamlNestingRefused, false
			}
			nesting.levels = nesting.levels[:len(nesting.levels)-1]
		}
		top := len(nesting.levels) - 1
		switch {
		case top < 0:
			nesting.levels = append(nesting.levels, yamlLevel{column, shape.dash})
		case nesting.levels[top].column < column:
			return yamlNestingRefused, false
		case nesting.levels[top].sequence && !shape.dash:
			// A sequence ends at a line that is no item, which only a mapping at the same column,
			// one the sequence is the indentless value of, takes as its next entry, and only as
			// an entry.
			nesting.levels = nesting.levels[:top]
			if top == 0 || nesting.levels[top-1].column != column || nesting.levels[top-1].sequence ||
				!keyLike {
				return yamlNestingRefused, false
			}
		case !nesting.levels[top].sequence && shape.dash:
			return yamlNestingRefused, false
		case !nesting.levels[top].sequence && !keyLike:
			// readBlockMapping refuses a line of an open mapping with no `:` ("can not read an
			// implicit mapping pair; a colon is missed").
			return yamlNestingRefused, false
		}
	} else if entry {
		nesting.levels = append(nesting.levels, yamlLevel{column, shape.dash || indentless})
	}
	nesting.levels = append(nesting.levels, shape.inner...)
	owner := shape.last
	if !entry {
		// A bare value on its own line is the value of the key above it.
		owner = pending
	}
	switch {
	case shape.tail == "" && !shape.block && entry:
		nesting.pending, nesting.pendingKey = shape.last, shape.keyed || shape.explicit && !shape.dash
	case shape.block:
		nesting.closed, nesting.closedPlain = owner, false
	case shape.tail != "":
		first := shape.tail[0]
		nesting.closed = owner
		nesting.closedPlain = first != '"' && first != '\'' && first != '[' && first != '{'
	}
	return yamlNestingRead, child
}

// yamlTextSeparated reports whether text holds a `:` before a space, a tab or its end.
func yamlTextSeparated(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] == ':' && (index+1 == len(text) || text[index+1] == ' ' || text[index+1] == '\t') {
			return true
		}
	}
	return false
}

// shapeOf reads a content line's shape, its comment cut and its ends trimmed to trimmed, at
// column indent, for line to read next. explicitKey is set for a `? key` line. Each dash after
// the first costs a name from the nesting's budget, before the line's list of them grows, and a
// line it cannot pay for is spent.
func (nesting *yamlNesting) shapeOf(trimmed string, indent int, explicitKey bool) yamlLineShape {
	budget := nesting.budget
	shape := yamlLineShape{indent: indent, separated: yamlTextSeparated(trimmed)}
	shape.inner = nesting.inner[:0]
	defer func() { nesting.inner = shape.inner[:0] }()
	header, headerIndent := trimmed, indent
	field, compact := cutSeparator(trimmed)
	if compact {
		header, headerIndent = field, headerIndent+len(trimmed)-len(field)
	}
	// dashes are the offsets of the line's sequence items, a bare `-` at its end included, whose
	// value starts on a later line.
	var dashBuffer [8]int
	dashes := dashBuffer[:0]
	item := header
	for {
		dashed := item == "-" || len(item) >= 2 && item[0] == '-' && (item[1] == ' ' || item[1] == '\t')
		if dashed && len(dashes) > 0 && !budget.name() {
			shape.spent = true
			return shape
		}
		if item == "-" {
			dashes, item = append(dashes, len(header)-1), ""
			break
		}
		if !dashed {
			break
		}
		dashes = append(dashes, len(header)-len(item))
		item = strings.TrimLeft(item[2:], " \t")
	}
	dash := -1
	if len(dashes) > 0 {
		dash = dashes[len(dashes)-1]
	}
	prefix := header[:len(header)-len(item)]
	base := headerIndent
	header, headerIndent = item, headerIndent+len(header)-len(item)
	raw, separated := header, false
	if header == "" || header[0] != '{' && header[0] != '[' {
		if _, value, found := splitKeyRaw(header); found {
			raw, separated = value, true
		}
	}
	raw = strings.TrimLeft(raw, " \t")
	// The last block collection the line starts is the compact mapping after its dashes, or else
	// the last sequence, and a tab before it is refused.
	if collection := dash; separated && !explicitKey {
		shape.tabbed = strings.ContainsRune(prefix, '\t')
	} else if collection > 0 {
		shape.tabbed = strings.ContainsRune(prefix[:collection], '\t')
	}
	if separated && !explicitKey && raw != "" && strings.IndexByte(`"'[{|>`, raw[0]) < 0 &&
		(yamlTextSeparated(raw) || strings.IndexByte("-?:", raw[0]) >= 0 &&
			(len(raw) == 1 || raw[1] == ' ' || raw[1] == '\t')) {
		shape.refused = true
	}
	// After a dash js-yaml reads a compact mapping, whose readBlockMapping refuses a `:` with no
	// `? key` before it, as at a line's own column.
	if _, colon := cutSeparator(item); len(dashes) > 0 && colon {
		shape.refused = true
	}
	switch {
	case explicitKey:
		shape.keyed, shape.last, shape.question = true, indent, true
		return shape
	case compact:
		shape.explicit, shape.last, shape.tail = true, indent, raw
		if separated {
			shape.inner = append(shape.inner, yamlLevel{headerIndent, false})
			shape.keyed, shape.last = true, headerIndent
		}
	case dash >= 0:
		shape.dash, shape.last, shape.tail = true, base+dash, raw
		// Each dash after the first opens a sequence at its column.
		for _, offset := range dashes[1:] {
			shape.inner = append(shape.inner, yamlLevel{base + offset, true})
		}
		if separated {
			shape.inner = append(shape.inner, yamlLevel{headerIndent, false})
			shape.keyed, shape.last = true, headerIndent
		}
	default:
		shape.keyed, shape.last, shape.tail = separated, indent, raw
	}
	if _, block := yamlBlockHeader(raw); block && (separated || dash >= 0 || compact) {
		shape.block = true
	}
	return shape
}
