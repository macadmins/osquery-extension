package terraform_providers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

// lockEntry is one provider a project's .terraform.lock.hcl pins: the version Terraform
// selected, the constraints that selection satisfied, and the checksums it recorded. Version is
// what the lock states, which is the version `terraform init` installs, not proof that one was
// installed.
type lockEntry struct {
	// Source is the provider's fully qualified address, such as
	// registry.terraform.io/hashicorp/aws, and Registry, Namespace and Name are its parts. A
	// private registry keeps its own host.
	Source    string
	Registry  string
	Namespace string
	Name      string
	Version   string
	// Constraints is the version constraint string from the configuration at the time of the
	// lock, empty when the lock records none.
	Constraints string
	// HashesRecorded is true when the lock has a hashes list with at least one entry, whether or
	// not any entry was well formed. Hashes has the well-formed entries, in file order, so
	// recorded with no hashes is a list the parser could not use.
	HashesRecorded bool
	Hashes         []string
}

// Listed reports whether the entry names a provider, which a diagnostic row's does not.
func (entry lockEntry) Listed() bool { return entry.Source != "" }

// parseResult is what one lock file yielded.
type parseResult struct {
	Entries []lockEntry

	// Dropped counts provider blocks that are not listed: a source or version outside its
	// grammar, longer than this table reports, containing a known credential format, or not a
	// literal string; a block with no version; and a repeat of a source already listed.
	Dropped int
	// NonASCIISources counts provider blocks whose source address has a non-ASCII character,
	// which Terraform accepts in a host, namespace or type and this table does not list.
	NonASCIISources int
	// DroppedValues counts values that fail their check where the provider is still listed: the
	// constraints, and each hash that is malformed or past maxHashesPerProvider.
	DroppedValues int
	// Truncated is true when the file has more providers than maxEntriesPerFile.
	Truncated bool
	// ErrorLine is the line of the first syntax error, or 1 when the file is rejected for another
	// reason. It is set only with Malformed.
	ErrorLine int
	// Malformed is true when the file is not a lock file this parser reads: invalid HCL, nested
	// too deeply or too complex to parse safely, containing anything at the top level but
	// provider and module blocks, or a block or an unknown attribute inside a provider block. Nothing is listed from it, because a
	// recovered fragment of a broken file can pair one provider's source with another's version.
	Malformed bool
}

// maxEntriesPerFile bounds the providers one lock file contributes, so a file's row count and
// memory do not grow with whatever a user writes into it. Terraform writes one block per
// provider a configuration uses, and a large root module uses a few dozen.
const maxEntriesPerFile = 500

// The caps on reported values. The grammars set no length limit, and each value is repeated on
// a row, so without a bound a 1 MiB value in a lock file under the size cap becomes gigabytes of
// output. A value over a cap is dropped and counted like one outside the grammar, never
// truncated, so nothing reported differs from what the file states. Real values are far under
// them: a source is about 40 bytes, a version under 20, constraints under 40, and a provider
// that Terraform has locked for every platform has about 20 hashes.
const (
	maxSourceLen         = 256
	maxRegistryLen       = 253
	maxVersionLen        = 128
	maxConstraintsLen    = 256
	maxHashesPerProvider = 256
	maxNestingDepth      = 32
)

// Terraform writes both hash schemes into a lock file. `zh:` is the SHA-256 of the provider's
// release archive, hex encoded. `h1:` is a SHA-256 over a manifest of the extracted files, base64
// encoded. Both are reported only in the form Terraform writes. Terraform's documentation notes
// it may introduce new hashing schemes, so a hash under another prefix is recorded but not
// reported, and is counted as a dropped value.
const (
	hashSchemeZip = "zh:"
	hashSchemeDir = "h1:"
)

// strictBase64 is the standard encoding with nonzero padding bits refused, so a digest has one
// spelling.
var strictBase64 = base64.StdEncoding.Strict()

// The grammars of the reported values. They are narrower than what Terraform accepts, so free
// text cannot reach a column: a value Terraform would accept and these refuse is dropped and
// counted, never reported altered.
var (
	// A provider address Terraform writes into a lock file has three parts, the registry host,
	// the namespace and the type, in the canonical form its lock file reader requires
	// (hashicorp/terraform internal/depsfile/locks_file.go): lowercase, and no port 443, which is
	// the default. Each host label and part is letters, digits and dashes with no leading or
	// trailing dash; the namespace may also have underscores, not at either end
	// (hashicorp/terraform-registry-address ParseProviderPart and ParseProviderNamespace).
	// Terraform refuses two dashes in a row in the namespace or type, and in a host label as the
	// third and fourth characters (golang.org/x/net/idna's lookup profile), which also marks a
	// punycode label that Terraform writes decoded. Terraform also writes an address with
	// non-ASCII letters, such as an internationalized registry host, in Unicode; parseLock counts
	// that separately (NonASCIISources) rather than listing it, so every reported value is ASCII.
	hostLabel   = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	registryRe  = regexp.MustCompile(`^` + hostLabel + `(\.` + hostLabel + `)*(:[1-9][0-9]{0,4})?$`)
	namespaceRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$`)
	typeRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	// A version as Terraform's lock file reader requires it, with no leading v, and an optional
	// pre-release and build metadata. Each of those is letters, digits, dots and dashes in any
	// order, as Terraform's version scanner accepts them (raw_scan.rl in apparentlymart/
	// go-versions) and writes them back unchanged. A provider from a local mirror can have build
	// metadata, as in 1.2.3+local.
	versionRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	// One constraint clause in the normalized form Terraform's lock file reader requires
	// (VersionConstraintsString in hashicorp/terraform internal/getproviders/providerreqs): an
	// operator and one space, or none for an exact version, then a three-part version, or a two-
	// or three-part one after ~>, with an optional pre-release and build metadata, as in
	// ">= 4.0.0", "~> 5.0" or "1.2.3+local", which Terraform writes for a provider from a local
	// mirror.
	constraintClauseRe = regexp.MustCompile(`^(> |>= |<= |< |!= |~> )?` +
		`(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?` +
		`(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$`)
)

// constraintPriority orders clauses with the same version as Terraform does, by operator. A
// pessimistic constraint written with three parts allows patch releases only, and one written with
// two allows minor releases.
var constraintPriority = map[string]int{
	"> ": 1, ">= ": 2, "": 3, "~> patch": 4, "~> minor": 5, "<= ": 6, "< ": 7, "!= ": 8,
}

// credentialFree reports whether no value contains a known credential format. The grammars admit
// letters, digits and a few punctuation marks, which a token is made of, and the parser never
// resolves a value, so the grammar alone does not keep a token out. The check uses only the
// formats ordinary names do not share (redact.ContainsDistinctiveToken). A value that matches is
// dropped and counted, never reported rewritten.
func credentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}

// splitSource checks a provider address against its grammar and returns its parts. The length
// check runs first, so the grammar and credential checks never scan an oversized value.
func splitSource(source string) (registry, namespace, name string, ok bool) {
	if len(source) > maxSourceLen {
		return "", "", "", false
	}
	parts := strings.Split(source, "/")
	if len(parts) != 3 || len(parts[0]) > maxRegistryLen || !registryRe.MatchString(parts[0]) ||
		!validPort(parts[0]) || !validHostLabels(parts[0]) || !namespaceRe.MatchString(parts[1]) ||
		!typeRe.MatchString(parts[2]) || strings.Contains(parts[1], "--") ||
		strings.Contains(parts[2], "--") || !lockable(parts[0], parts[1], parts[2]) ||
		!credentialFree(source) {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// validHostLabels reports whether no label of a registry host has dashes as its third and fourth
// characters, which Terraform's host check refuses.
func validHostLabels(registry string) bool {
	host, _, _ := strings.Cut(registry, ":")
	for _, label := range strings.Split(host, ".") {
		if len(label) > 4 && label[2:4] == "--" {
			return false
		}
	}
	return true
}

// lockable reports whether Terraform can lock the provider. A built-in provider, at
// terraform.io/builtin, ships inside Terraform and has no lock, and Terraform refuses a type
// starting with terraform-, which only repeats the prefix of a provider's repository name
// (hashicorp/terraform-registry-address ParseProviderSource, hashicorp/terraform
// internal/depsfile ProviderIsLockable).
func lockable(registry, namespace, name string) bool {
	return (registry != "terraform.io" || namespace != "builtin") &&
		!strings.HasPrefix(name, "terraform-")
}

// validPort reports whether a registry host's port, if it has one, is one Terraform writes: 1
// to 65535, and not 443, the default it leaves out.
func validPort(registry string) bool {
	_, port, found := strings.Cut(registry, ":")
	if !found {
		return true
	}
	number, err := strconv.Atoi(port)
	return err == nil && number <= 65535 && number != 443
}

// validVersion reports whether a provider version can be reported.
func validVersion(version string) bool {
	if len(version) > maxVersionLen || !credentialFree(version) {
		return false
	}
	match := versionRe.FindStringSubmatch(version)
	if match == nil {
		return false
	}
	// Terraform's version library stores each part in a uint64, so a larger one is not a version
	// it can read.
	for _, part := range match[1:4] {
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return false
		}
	}
	return true
}

// validConstraints reports whether a constraint string can be reported: empty, which Terraform
// reads as no constraints, or clauses in the normalized form its lock file reader requires,
// joined by a comma and a space, each once and in Terraform's order.
func validConstraints(constraints string) bool {
	if constraints == "" {
		return true
	}
	if len(constraints) > maxConstraintsLen || !credentialFree(constraints) {
		return false
	}
	var previous constraintClause
	for index, text := range strings.Split(constraints, ", ") {
		clause, ok := parseConstraintClause(text)
		if !ok || (index > 0 && !constraintBefore(previous, clause)) {
			return false
		}
		previous = clause
	}
	return true
}

// constraintClause is one parsed clause: the operator's priority and the version it bounds.
type constraintClause struct {
	priority             int
	major, minor, patch  uint64
	prerelease, metadata string
}

// parseConstraintClause parses one clause in normalized form.
func parseConstraintClause(text string) (constraintClause, bool) {
	match := constraintClauseRe.FindStringSubmatch(text)
	if match == nil {
		return constraintClause{}, false
	}
	operator, patch := match[1], match[4]
	key := operator
	switch {
	case operator == "~> " && patch == "":
		key = "~> minor"
	case operator == "~> ":
		key = "~> patch"
	case patch == "":
		return constraintClause{}, false
	}
	if patch == "" {
		patch = "0"
	}
	clause := constraintClause{priority: constraintPriority[key], prerelease: match[5],
		metadata: match[6]}
	var errs [3]error
	clause.major, errs[0] = strconv.ParseUint(match[2], 10, 64)
	clause.minor, errs[1] = strconv.ParseUint(match[3], 10, 64)
	clause.patch, errs[2] = strconv.ParseUint(patch, 10, 64)
	return clause, errs[0] == nil && errs[1] == nil && errs[2] == nil
}

// constraintBefore reports whether clause a comes strictly before b in Terraform's order: by
// version, then by operator. Equal clauses are not in order, because Terraform writes each once.
func constraintBefore(a, b constraintClause) bool {
	if order := compareBoundaries(a, b); order != 0 {
		return order < 0
	}
	return a.priority < b.priority
}

// compareBoundaries orders two clauses' versions as Terraform does: by precedence, with a release
// after its pre-releases, then by build metadata.
func compareBoundaries(a, b constraintClause) int {
	switch {
	case a.major != b.major:
		return compareNumbers(a.major, b.major)
	case a.minor != b.minor:
		return compareNumbers(a.minor, b.minor)
	case a.patch != b.patch:
		return compareNumbers(a.patch, b.patch)
	case a.prerelease != b.prerelease:
		switch {
		case a.prerelease == "":
			return 1
		case b.prerelease == "", extraLess(a.prerelease, b.prerelease):
			return -1
		}
		return 1
	case a.metadata == b.metadata:
		return 0
	case extraLess(a.metadata, b.metadata):
		return -1
	}
	return 1
}

func compareNumbers(a, b uint64) int {
	if a < b {
		return -1
	}
	return 1
}

// extraLess orders two pre-release or build metadata strings as Terraform's version library does
// (VersionExtra.LessThan in apparentlymart/go-versions): part by part, where a string that runs
// out of dot-separated parts first comes first, and the last parts compare as numbers when both
// are digits, a number before a word, and otherwise as text.
func extraLess(a, b string) bool {
	for a != b {
		dotA, dotB := strings.IndexByte(a, '.'), strings.IndexByte(b, '.')
		switch {
		case dotA == -1 && dotB != -1:
			return true
		case dotB == -1 && dotA != -1:
			return false
		case dotA == -1:
			return partLess(a, b)
		case a[:dotA] != b[:dotB]:
			return partLess(a[:dotA], b[:dotB])
		}
		a, b = a[dotA+1:], b[dotB+1:]
	}
	return false
}

// partLess compares one part: numbers by value, a number before a word, and words as text.
func partLess(a, b string) bool {
	numericA, numericB := allDigits(a), allDigits(b)
	switch {
	case numericA && !numericB:
		return true
	case numericB && !numericA:
		return false
	case numericA && len(a) != len(b):
		return len(a) < len(b)
	}
	return a < b
}

func allDigits(text string) bool {
	for _, char := range text {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

// validHash reports whether a hash is one Terraform writes: `zh:` and 64 lowercase hex digits,
// or `h1:` and the canonical base64 encoding of a SHA-256 digest. An entry with another scheme
// or a payload of another length is not a record a verifier could use, and listing it would
// overstate what the lock file can verify. Base64 decoding skips carriage returns and newlines,
// so an `h1:` payload must also equal its digest's encoding.
// A hash containing a known credential format is dropped as every other value is.
func validHash(hash string) bool {
	if !credentialFree(hash) {
		return false
	}
	if payload, ok := strings.CutPrefix(hash, hashSchemeZip); ok {
		decoded, err := hex.DecodeString(payload)
		return err == nil && len(decoded) == sha256.Size && payload == strings.ToLower(payload)
	}
	if payload, ok := strings.CutPrefix(hash, hashSchemeDir); ok {
		decoded, err := strictBase64.DecodeString(payload)
		return err == nil && len(decoded) == sha256.Size &&
			strictBase64.EncodeToString(decoded) == payload
	}
	return false
}

// tooDeep reports whether data nests brackets deeper than maxNestingDepth, counting them without
// regard to quotes or comments. It is the cheap first check, refusing a long run of brackets
// before the file is tokenized. A lock file nests two deep, a block containing a list. A string
// containing many brackets also trips it, which no lock file has. Brackets inside a comment can
// cancel the count, so tooComplex checks the tokens as well.
func tooDeep(data []byte) bool {
	depth := 0
	for _, char := range data {
		switch char {
		case '{', '[', '(':
			depth++
			if depth > maxNestingDepth {
				return true
			}
		case '}', ']', ')':
			if depth > 0 {
				depth--
			}
		}
	}
	return false
}

// tooComplex reports whether the file's HCL tokens could exhaust the parser's recursion, which
// is a fatal error that panic recovery cannot catch, so it would end the extension and every
// table with it. Tokens put brackets inside comments and strings out of the count. A lock file
// has only names, quoted strings, `=`, commas, comments, and braces and brackets two deep. The
// file is refused when its braces and brackets nest deeper than maxNestingDepth, or when it has
// more than maxNestingDepth other tokens, such as parentheses, operators and interpolations,
// each of which the parser can recurse on.
func tooComplex(data []byte) bool {
	tokens, _ := hclsyntax.LexConfig(data, lockFile, hcl.InitialPos)
	depth, others := 0, 0
	for _, token := range tokens {
		switch token.Type {
		case hclsyntax.TokenOBrace, hclsyntax.TokenOBrack:
			depth++
			if depth > maxNestingDepth {
				return true
			}
		case hclsyntax.TokenCBrace, hclsyntax.TokenCBrack:
			if depth > 0 {
				depth--
			}
		case hclsyntax.TokenIdent, hclsyntax.TokenOQuote, hclsyntax.TokenQuotedLit,
			hclsyntax.TokenCQuote, hclsyntax.TokenEqual, hclsyntax.TokenComma,
			hclsyntax.TokenNewline, hclsyntax.TokenComment, hclsyntax.TokenEOF:
		default:
			others++
			if others > maxNestingDepth {
				return true
			}
		}
	}
	return false
}

// parseLock reads the provider pins from a .terraform.lock.hcl.
//
// The file is parsed as HCL by hclsyntax and its syntax tree is read directly: no expression is
// evaluated, so a reference, a function call or an operator is a value this parser refuses, not
// one it computes. A lock file is generated and contains only literal strings and a list of them.
func parseLock(data []byte) parseResult {
	// Terraform writes only `#` comments, and no value grammar admits `*`. The tokenizer's time
	// grows with the square of the number of unclosed `/*` comments, so they are refused first.
	if bytes.Contains(data, []byte("/*")) || tooDeep(data) || tooComplex(data) {
		return parseResult{Malformed: true, ErrorLine: 1}
	}
	file, diagnostics := hclsyntax.ParseConfig(data, lockFile, hcl.InitialPos)
	if file == nil || diagnostics.HasErrors() {
		return parseResult{Malformed: true, ErrorLine: errorLine(diagnostics)}
	}
	body, isBody := file.Body.(*hclsyntax.Body)
	if !isBody {
		return parseResult{Malformed: true, ErrorLine: 1}
	}
	if len(body.Attributes) > 0 {
		return parseResult{Malformed: true, ErrorLine: firstAttributeLine(body.Attributes)}
	}
	var result parseResult
	listed := make(map[string]struct{}, len(body.Blocks))
	for _, block := range body.Blocks {
		// Terraform reserves `module "<path>"` blocks for future module locks, and only warns
		// about one, so it is skipped rather than making the file malformed.
		if block.Type == "module" && len(block.Labels) == 1 {
			continue
		}
		if block.Type != "provider" || len(block.Labels) != 1 {
			return parseResult{Malformed: true, ErrorLine: max(block.TypeRange.Start.Line, 1)}
		}
		// Terraform reads a provider block against a fixed schema and refuses the file for a
		// block or an attribute outside it (hashicorp/terraform internal/depsfile/locks_file.go),
		// so the file is malformed.
		if len(block.Body.Blocks) > 0 {
			return parseResult{Malformed: true,
				ErrorLine: max(block.Body.Blocks[0].TypeRange.Start.Line, 1)}
		}
		if line := unknownAttributeLine(block.Body.Attributes); line > 0 {
			return parseResult{Malformed: true, ErrorLine: line}
		}
		// Past the cap, every block is still checked for what makes the file malformed, and
		// nothing more is listed or counted.
		if result.Truncated {
			continue
		}
		if !isASCII(block.Labels[0]) {
			result.NonASCIISources++
			continue
		}
		entry, droppedValues, ok := providerEntry(block)
		if !ok {
			result.Dropped++
			continue
		}
		if _, repeated := listed[entry.Source]; repeated {
			result.Dropped++
			continue
		}
		// Checked after validity and repetition, so the cap reports truncation only when an
		// entry that would have been listed is cut.
		if len(result.Entries) >= maxEntriesPerFile {
			result.Truncated = true
			continue
		}
		listed[entry.Source] = struct{}{}
		result.Entries = append(result.Entries, entry)
		// Counted only for a provider that is listed, so a repeated or truncated provider adds
		// no values_dropped row beside its own.
		result.DroppedValues += droppedValues
	}
	return result
}

// unknownAttributeLine returns the first line with an attribute a provider block cannot have, or
// 0 when every attribute is version, constraints or hashes.
func unknownAttributeLine(attributes hclsyntax.Attributes) int {
	unknown := hclsyntax.Attributes{}
	for name, attribute := range attributes {
		switch name {
		case "version", "constraints", "hashes":
		default:
			unknown[name] = attribute
		}
	}
	if len(unknown) == 0 {
		return 0
	}
	return firstAttributeLine(unknown)
}

// isASCII reports whether text has only ASCII characters.
func isASCII(text string) bool {
	for index := range len(text) {
		if text[index] >= 0x80 {
			return false
		}
	}
	return true
}

// firstAttributeLine returns the first line with a top-level attribute, which a lock file never
// has, for the malformed row.
func firstAttributeLine(attributes hclsyntax.Attributes) int {
	first := 0
	for _, attribute := range attributes {
		if line := attribute.SrcRange.Start.Line; line > 0 && (first == 0 || line < first) {
			first = line
		}
	}
	return max(first, 1)
}

// errorLine returns the line of the first error diagnostic, or 1 when there is none.
func errorLine(diagnostics hcl.Diagnostics) int {
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == hcl.DiagError && diagnostic.Subject != nil &&
			diagnostic.Subject.Start.Line > 0 {
			return diagnostic.Subject.Start.Line
		}
	}
	return 1
}

// providerEntry maps one `provider "<source>" { ... }` block onto an entry and the number of its
// values that failed their checks. It reports false when the block cannot be listed: its source
// or version fails its check, or the version is absent. A constraints value or a hash that fails
// its check is counted and the provider is still listed, because the pin itself is valid.
func providerEntry(block *hclsyntax.Block) (lockEntry, int, bool) {
	registry, namespace, name, ok := splitSource(block.Labels[0])
	if !ok {
		return lockEntry{}, 0, false
	}
	version, ok := literalString(block.Body.Attributes["version"])
	if !ok || !validVersion(version) {
		return lockEntry{}, 0, false
	}
	entry := lockEntry{Source: block.Labels[0], Registry: registry, Namespace: namespace,
		Name: name, Version: version}
	droppedValues := 0

	if attribute, present := block.Body.Attributes["constraints"]; present {
		constraints, literal := literalString(attribute)
		switch {
		case literal && validConstraints(constraints):
			entry.Constraints = constraints
		default:
			droppedValues++
		}
	}
	if attribute, present := block.Body.Attributes["hashes"]; present {
		hashes, nonStrings, isList := literalStrings(attribute)
		entry.HashesRecorded = !isList || len(hashes)+nonStrings > 0
		switch {
		case !isList:
			droppedValues++
		case len(hashes)+nonStrings == 0:
			// Terraform refuses a hashes list that is present and empty.
			droppedValues++
		default:
			droppedValues += nonStrings
		}
		for _, hash := range hashes {
			if len(entry.Hashes) >= maxHashesPerProvider || !validHash(hash) {
				droppedValues++
				continue
			}
			entry.Hashes = append(entry.Hashes, hash)
		}
	}
	return entry, droppedValues, true
}

// literalString returns the value of an attribute written as one quoted string with no
// interpolation, and false for an absent attribute or any other expression.
func literalString(attribute *hclsyntax.Attribute) (string, bool) {
	if attribute == nil {
		return "", false
	}
	return literalExpr(attribute.Expr)
}

// literalExpr returns the text of a plain string expression: a template with no parts, which is
// the empty string, or with one literal part.
func literalExpr(expr hclsyntax.Expression) (string, bool) {
	template, ok := expr.(*hclsyntax.TemplateExpr)
	if !ok {
		return "", false
	}
	switch len(template.Parts) {
	case 0:
		return "", true
	case 1:
		literal, isLiteral := template.Parts[0].(*hclsyntax.LiteralValueExpr)
		if !isLiteral || !literal.Val.IsKnown() || literal.Val.IsNull() ||
			!literal.Val.Type().Equals(cty.String) {
			return "", false
		}
		return literal.Val.AsString(), true
	}
	return "", false
}

// literalStrings returns the elements of an attribute written as a list that are plain strings,
// and how many elements are not. It reports false when the attribute is not a list.
func literalStrings(attribute *hclsyntax.Attribute) (elements []string, nonStrings int, isList bool) {
	tuple, ok := attribute.Expr.(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil, 0, false
	}
	elements = make([]string, 0, len(tuple.Exprs))
	for _, expr := range tuple.Exprs {
		text, isString := literalExpr(expr)
		if !isString {
			nonStrings++
			continue
		}
		elements = append(elements, text)
	}
	return elements, nonStrings, true
}
