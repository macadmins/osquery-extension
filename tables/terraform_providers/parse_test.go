package terraform_providers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/redact"
)

var (
	zipHash = zipHashOf("a")
	dirHash = dirHashOf("a")
	// The hash of a different input, for a lock that records several.
	otherZipHash = zipHashOf("b")
	otherDirHash = dirHashOf("b")
)

func zipHashOf(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "zh:" + hex.EncodeToString(sum[:])
}

func dirHashOf(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "h1:" + base64.StdEncoding.EncodeToString(sum[:])
}

// lockBlock renders one provider block the way Terraform writes it.
func lockBlock(source, version, constraints string, hashes ...string) string {
	var block strings.Builder
	block.WriteString("provider " + strconv.Quote(source) + " {\n  version = " + strconv.Quote(version) + "\n")
	if constraints != "" {
		block.WriteString("  constraints = " + strconv.Quote(constraints) + "\n")
	}
	if len(hashes) > 0 {
		block.WriteString("  hashes = [\n")
		for _, hash := range hashes {
			block.WriteString("    " + strconv.Quote(hash) + ",\n")
		}
		block.WriteString("  ]\n")
	}
	block.WriteString("}\n")
	return block.String()
}

const lockHeader = "# This file is maintained automatically by \"terraform init\".\n\n"

// TestParseLock covers what a lock file lists for each form it can have.
func TestParseLock(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	for _, testCase := range []struct {
		name string
		data string
		want []lockEntry
	}{
		{"one provider with everything", lockHeader + lockBlock(aws, "5.31.0", "~> 5.0", zipHash, dirHash),
			[]lockEntry{{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp",
				Name: "aws", Version: "5.31.0", Constraints: "~> 5.0", HashesRecorded: true,
				Hashes: []string{zipHash, dirHash}}}},
		{"several providers in file order, one on a private registry",
			lockHeader + lockBlock(aws, "5.31.0", ">= 4.0.0, < 6.0.0", dirHash) +
				lockBlock("registry.terraform.io/hashicorp/random", "3.6.0", "", otherZipHash) +
				lockBlock("registry.corp.example.com:8443/platform/internal-cloud", "0.4.1-beta.2", "0.4.1-beta.2", otherDirHash),
			[]lockEntry{
				{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp", Name: "aws",
					Version: "5.31.0", Constraints: ">= 4.0.0, < 6.0.0", HashesRecorded: true, Hashes: []string{dirHash}},
				{Source: "registry.terraform.io/hashicorp/random", Registry: "registry.terraform.io",
					Namespace: "hashicorp", Name: "random", Version: "3.6.0", HashesRecorded: true,
					Hashes: []string{otherZipHash}},
				{Source: "registry.corp.example.com:8443/platform/internal-cloud",
					Registry: "registry.corp.example.com:8443", Namespace: "platform", Name: "internal-cloud",
					Version: "0.4.1-beta.2", Constraints: "0.4.1-beta.2", HashesRecorded: true,
					Hashes: []string{otherDirHash}},
			}},
		{"constraints absent", lockBlock(aws, "5.31.0", "", dirHash),
			[]lockEntry{{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp", Name: "aws",
				Version: "5.31.0", HashesRecorded: true, Hashes: []string{dirHash}}}},
		{"hashes absent", lockBlock(aws, "5.31.0", "~> 5.0"),
			[]lockEntry{{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp", Name: "aws",
				Version: "5.31.0", Constraints: "~> 5.0"}}},
		{"empty constraints mean none", "provider \"" + aws + "\" {\n  version = \"1.0.0\"\n  constraints = \"\"\n}\n",
			[]lockEntry{{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp", Name: "aws",
				Version: "1.0.0"}}},
		{"an empty file lists nothing", "", nil},
		{"comments only", lockHeader, nil},
		{"a module block is skipped, as Terraform only warns about one",
			"module \"./network\" {\n}\n" + lockBlock(aws, "1.0.0", ""),
			[]lockEntry{{Source: aws, Registry: "registry.terraform.io", Namespace: "hashicorp", Name: "aws",
				Version: "1.0.0"}}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLock([]byte(testCase.data))
			if result.Malformed || result.Dropped != 0 || result.DroppedValues != 0 || result.Truncated {
				t.Errorf("result = %+v, want a clean parse", result)
			}
			if !reflect.DeepEqual(result.Entries, testCase.want) {
				t.Errorf("entries = %+v, want %+v", result.Entries, testCase.want)
			}
		})
	}
}

// TestParseLockMalformed: a file that is not a lock file lists nothing from itself, whatever
// providers a recovering parser could pull out of it.
func TestParseLockMalformed(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	valid := lockBlock(aws, "5.31.0", "~> 5.0", dirHash)
	for name, data := range map[string]string{
		"an unterminated block":                   valid + "provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.6.0\"\n",
		"an unterminated string":                  valid + "provider \"registry.terraform.io/hashicorp/random {\n}\n",
		"not HCL":                                 "<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> branch\n",
		"binary":                                  "\x00\x01\x02\xff\xfe",
		"a duplicate attribute":                   "provider \"" + aws + "\" {\n  version = \"1.0.0\"\n  version = \"2.0.0\"\n}\n",
		"a top-level attribute":                   valid + "locked = true\n",
		"another top-level block":                 valid + "terraform {\n}\n",
		"a provider with no label":                "provider {\n  version = \"1.0.0\"\n}\n",
		"a provider with two labels":              "provider \"a\" \"b\" {\n  version = \"1.0.0\"\n}\n",
		"nested past the limit":                   "provider \"" + aws + "\" {\n  version = \"1.0.0\"\n  hashes = " + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "\n}\n",
		"a million opening brackets":              strings.Repeat("[", 1<<20),
		"a deeply nested object literal":          "provider \"" + aws + "\" {\n  hashes = " + strings.Repeat("{a=", 100) + "1" + strings.Repeat("}", 100) + "\n}\n",
		"an attribute the format does not define": "provider \"" + aws + "\" {\n  version = \"1.0.0\"\n  future = \"x\"\n}\n",
		"a module block with no label":            "module {\n}\n" + valid,
		"a block inside a provider":               "provider \"" + aws + "\" {\n  version = \"5.0.0\"\n  hashes {\n    value = \"x\"\n  }\n}\n",
		// Each closing parenthesis inside a comment cancels an opening one in the byte count.
		"parentheses hidden by comments": "provider \"" + aws + "\" {\n  version = " + strings.Repeat("(/*)*/", 40) + "\"5.0.0\"" + strings.Repeat(")", 40) + "\n}\n",
		"a chain of unary operators":     "provider \"" + aws + "\" {\n  version = " + strings.Repeat("-", 40) + "1\n}\n",
		"a chain of conditionals":        "provider \"" + aws + "\" {\n  version = " + strings.Repeat("a ? b : ", 40) + "c\n}\n",
		"a block comment":                valid + "/* a comment */\n",
		"unclosed block comments":        valid + strings.Repeat("/* ", 20000),
		"heredocs":                       "provider \"" + aws + "\" {\n  version = " + strings.Repeat("<<EOF\n", 40000),
		"nested interpolations":          "provider \"" + aws + "\" {\n  version = " + strings.Repeat("\"${", 40) + "1" + strings.Repeat("}\"", 40) + "\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := parseLock([]byte(data))
			if !result.Malformed || len(result.Entries) != 0 || result.ErrorLine < 1 {
				t.Errorf("result = %+v, want malformed with no entries", result)
			}
		})
	}
}

// TestParseLockOversized: a value over its cap is dropped and counted, never truncated.
func TestParseLockOversized(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	long := strings.Repeat("a", 300)
	var tooManyHashes []string
	for index := range maxHashesPerProvider + 3 {
		tooManyHashes = append(tooManyHashes, zipHashOf(strconv.Itoa(index)))
	}
	for _, testCase := range []struct {
		name          string
		data          string
		entries       int
		dropped       int
		droppedValues int
		hashes        int
	}{
		{"a source over its cap", lockBlock("registry.terraform.io/hashicorp/"+long, "1.0.0", ""), 0, 1, 0, 0},
		{"a version over its cap", lockBlock(aws, "1.0.0-"+strings.Repeat("a", 200), ""), 0, 1, 0, 0},
		{"constraints over their cap", lockBlock(aws, "1.0.0", ">= "+strings.Repeat("1", 300)), 1, 0, 1, 0},
		{"more hashes than the cap", lockBlock(aws, "1.0.0", "", tooManyHashes...), 1, 0, 3, maxHashesPerProvider},
		{"a value at its cap is kept", lockBlock(aws, "1.0.0", ">= 1.1.1-"+strings.Repeat("a", maxConstraintsLen-9)), 1, 0, 0, 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLock([]byte(testCase.data))
			hashes := 0
			for _, entry := range result.Entries {
				hashes += len(entry.Hashes)
				if len(entry.Source) > maxSourceLen || len(entry.Version) > maxVersionLen ||
					len(entry.Constraints) > maxConstraintsLen {
					t.Errorf("an oversized value was kept: %+v", entry)
				}
			}
			if result.Malformed || len(result.Entries) != testCase.entries || result.Dropped != testCase.dropped ||
				result.DroppedValues != testCase.droppedValues || hashes != testCase.hashes {
				t.Errorf("result = %+v (%d hashes), want %d entries, %d dropped, %d values dropped, %d hashes",
					result, hashes, testCase.entries, testCase.dropped, testCase.droppedValues, testCase.hashes)
			}
		})
	}
}

// TestParseLockCredentialShapedValues: a value in a grammar that admits letters and digits is
// still dropped when it contains a known credential format, and never reported rewritten.
func TestParseLockCredentialShapedValues(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	for _, testCase := range []struct {
		name          string
		data          string
		entries       int
		dropped       int
		droppedValues int
	}{
		// Each token below passes the address grammar, so only the credential check drops it; the
		// control beside it is the same address with the token too short to match.
		{"a namespace containing a GitHub token", lockBlock("registry.terraform.io/ghp_"+strings.Repeat("a1", 12)+"/aws", "1.0.0", ""), 0, 1, 0},
		{"control: a namespace like a GitHub token", lockBlock("registry.terraform.io/ghp_a1/aws", "1.0.0", ""), 1, 0, 0},
		{"a type containing a GitLab token", lockBlock("registry.terraform.io/hashicorp/glpat-"+strings.Repeat("x1", 12), "1.0.0", ""), 0, 1, 0},
		{"control: a type like a GitLab token", lockBlock("registry.terraform.io/hashicorp/glpat-x1", "1.0.0", ""), 1, 0, 0},
		{"a registry host containing a Slack token", lockBlock("xoxb-"+strings.Repeat("a1", 6)+".example.com/hashicorp/aws", "1.0.0", ""), 0, 1, 0},
		{"control: a registry host like a Slack token", lockBlock("xoxb-a1.example.com/hashicorp/aws", "1.0.0", ""), 1, 0, 0},
		{"a version containing a token", lockBlock(aws, "1.0.0-glpat-"+strings.Repeat("x", 24), ""), 0, 1, 0},
		{"constraints containing a token", lockBlock(aws, "1.0.0", ">= 1.0.0-glpat-"+strings.Repeat("x", 24)), 1, 0, 1},
		{"a credential assignment as constraints", lockBlock(aws, "1.0.0", "--token=opaque"), 1, 0, 1},
		{"an ordinary name that begins like a key prefix", lockBlock("registry.terraform.io/sk-payments/aws-client", "1.0.0", ""), 1, 0, 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLock([]byte(testCase.data))
			if len(result.Entries) != testCase.entries || result.Dropped != testCase.dropped ||
				result.DroppedValues != testCase.droppedValues {
				t.Errorf("result = %+v, want %d entries, %d dropped, %d values dropped", result,
					testCase.entries, testCase.dropped, testCase.droppedValues)
			}
			for _, entry := range result.Entries {
				if redact.ContainsDistinctiveToken(entry.Source+" "+entry.Version+" "+entry.Constraints) ||
					strings.Contains(entry.Constraints, "token") {
					t.Errorf("a credential reached an entry: %+v", entry)
				}
			}
		})
	}
}

// TestParseLockValuesAreLiteral: no expression is evaluated, so a reference, a call or an
// operator is a value the parser refuses.
func TestParseLockValuesAreLiteral(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	open := "provider \"" + aws + "\" {\n"
	for _, testCase := range []struct {
		name          string
		data          string
		entries       int
		dropped       int
		droppedValues int
		hashes        int
	}{
		{"a reference as the version", open + "  version = var.version\n}\n", 0, 1, 0, 0},
		{"a call as the version", open + "  version = upper(\"1.0.0\")\n}\n", 0, 1, 0, 0},
		{"an interpolated version", open + "  version = \"${var.v}\"\n}\n", 0, 1, 0, 0},
		{"a concatenated version", open + "  version = \"1.0\" + \".0\"\n}\n", 0, 1, 0, 0},
		{"a number as the version", open + "  version = 1\n}\n", 0, 1, 0, 0},
		{"no version", open + "  constraints = \"~> 5.0\"\n}\n", 0, 1, 0, 0},
		{"an empty version", open + "  version = \"\"\n}\n", 0, 1, 0, 0},
		{"a reference as the constraints", open + "  version = \"1.0.0\"\n  constraints = var.c\n}\n", 1, 0, 1, 0},
		{"a reference as the hashes", open + "  version = \"1.0.0\"\n  hashes = var.h\n}\n", 1, 0, 1, 0},
		{"a number among the hashes", open + "  version = \"1.0.0\"\n  hashes = [1, \"" + zipHash + "\"]\n}\n", 1, 0, 1, 1},
		{"an object as the hashes", open + "  version = \"1.0.0\"\n  hashes = { a = 1 }\n}\n", 1, 0, 1, 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := parseLock([]byte(testCase.data))
			hashes := 0
			for _, entry := range result.Entries {
				hashes += len(entry.Hashes)
			}
			if result.Malformed || len(result.Entries) != testCase.entries || result.Dropped != testCase.dropped ||
				result.DroppedValues != testCase.droppedValues || hashes != testCase.hashes {
				t.Errorf("result = %+v, want %d entries, %d dropped, %d values dropped, %d hashes", result,
					testCase.entries, testCase.dropped, testCase.droppedValues, testCase.hashes)
			}
		})
	}
}

// TestParseLockHashes: only the forms Terraform writes are kept, and the rest are counted.
func TestParseLockHashes(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	// The last character of a 32-byte digest's encoding has two padding bits that must be
	// zero. Setting one names the same bytes under a second spelling.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	payload := strings.TrimPrefix(dirHash, "h1:")
	last := strings.IndexByte(alphabet, payload[len(payload)-2])
	nonCanonical := "h1:" + payload[:len(payload)-2] + string(alphabet[last|1]) + "="
	if _, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(nonCanonical, "h1:")); err != nil {
		t.Fatalf("the fixture must decode leniently: %v", err)
	}
	for name, testCase := range map[string]struct {
		hash string
		kept bool
	}{
		"a zip hash":                       {zipHash, true},
		"a directory hash":                 {dirHash, true},
		"uppercase hex":                    {"zh:" + strings.ToUpper(strings.TrimPrefix(zipHash, "zh:")), false},
		"a short zip hash":                 {zipHash[:len(zipHash)-2], false},
		"a long zip hash":                  {zipHash + "00", false},
		"non-hex digits":                   {"zh:" + strings.Repeat("g", 64), false},
		"a short directory hash":           {dirHash[:len(dirHash)-4], false},
		"padding bits not zero":            {nonCanonical, false},
		"a credential in a directory hash": {"h1:AKIA" + strings.Repeat("A", 39) + "=", false},
		"a newline in a directory hash":    {dirHash[:20] + "\n" + dirHash[20:], false},
		"a trailing carriage return":       {dirHash + "\r\n", false},
		"an unknown scheme":                {"h2:" + strings.TrimPrefix(dirHash, "h1:"), false},
		"no scheme":                        {strings.TrimPrefix(zipHash, "zh:"), false},
		"a credential as a payload":        {"zh:ghp_" + strings.Repeat("a", 36), false},
		"empty":                            {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseLock([]byte(lockBlock(aws, "1.0.0", "", testCase.hash)))
			if len(result.Entries) != 1 || !result.Entries[0].HashesRecorded {
				t.Fatalf("result = %+v, want one provider with hashes recorded", result)
			}
			kept := len(result.Entries[0].Hashes) == 1
			if kept != testCase.kept || (!kept && result.DroppedValues != 1) {
				t.Errorf("hash %q: kept %v, values dropped %d, want kept %v", testCase.hash, kept,
					result.DroppedValues, testCase.kept)
			}
		})
	}
}

// TestParseLockHashListForms: a hashes list that is present and empty, which Terraform refuses,
// counts as one dropped value, and each element that is not a plain string counts as one, beside
// the well-formed hashes, which are kept.
func TestParseLockHashListForms(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	head := "provider \"" + aws + "\" {\n  version = \"1.0.0\"\n  hashes = "
	for name, testCase := range map[string]struct {
		hashes        string
		recorded      bool
		kept          int
		droppedValues int
	}{
		"an empty list":            {"[]", false, 0, 1},
		"not a list":               {strconv.Quote(dirHash), true, 0, 1},
		"two non-string elements":  {"[" + strconv.Quote(dirHash) + ", var.a, 7]", true, 1, 2},
		"only non-string elements": {"[var.a, var.b, var.c]", true, 0, 3},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseLock([]byte(head + testCase.hashes + "\n}\n"))
			if len(result.Entries) != 1 {
				t.Fatalf("result = %+v, want one provider", result)
			}
			entry := result.Entries[0]
			if entry.HashesRecorded != testCase.recorded || len(entry.Hashes) != testCase.kept ||
				result.DroppedValues != testCase.droppedValues {
				t.Errorf("result = %+v, want recorded %v, %d kept, %d values dropped", result,
					testCase.recorded, testCase.kept, testCase.droppedValues)
			}
		})
	}
}

// TestParseLockNonASCIISources: a source with a non-ASCII character anywhere, which Terraform
// accepts and writes in Unicode, is counted on its own and not listed, so a lock file that uses
// one says so rather than reporting a generic dropped entry.
func TestParseLockNonASCIISources(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	for _, source := range []string{"bücher.example/team/cloud", "registry.terraform.io/équipe/cloud",
		"registry.terraform.io/team/nuée"} {
		result := parseLock([]byte(lockBlock(aws, "5.0.0", "") + lockBlock(source, "1.0.0", "")))
		if len(result.Entries) != 1 || result.NonASCIISources != 1 || result.Dropped != 0 {
			t.Errorf("%s: result = %+v, want aws listed and one non-ASCII source counted", source, result)
		}
	}
}

// TestParseLockRepeatsAndCap: a repeated source is listed once, and a file past the per-file cap
// is cut and reported. A provider that is not listed adds no dropped values, even when its own
// values fail their checks.
func TestParseLockRepeatsAndCap(t *testing.T) {
	const aws = "registry.terraform.io/hashicorp/aws"
	result := parseLock([]byte(lockBlock(aws, "5.0.0", "") + lockBlock(aws, "6.0.0", "latest", "h2:x")))
	if len(result.Entries) != 1 || result.Entries[0].Version != "5.0.0" || result.Dropped != 1 ||
		result.DroppedValues != 0 {
		t.Errorf("result = %+v, want the first block listed, the repeat dropped and no values dropped",
			result)
	}

	var data strings.Builder
	for index := range maxEntriesPerFile + 2 {
		data.WriteString(lockBlock("registry.terraform.io/hashicorp/p"+strconv.Itoa(index), "1.0.0",
			"", "h2:x"))
	}
	if past := parseLock([]byte(data.String() + "terraform {\n}\n")); !past.Malformed {
		t.Errorf("result = %d entries, malformed %v, want a block past the cap to make the file malformed",
			len(past.Entries), past.Malformed)
	}
	result = parseLock([]byte(data.String()))
	if len(result.Entries) != maxEntriesPerFile || !result.Truncated ||
		result.DroppedValues != maxEntriesPerFile {
		t.Errorf("%d entries, truncated %v, %d values dropped, want %d, true and %d",
			len(result.Entries), result.Truncated, result.DroppedValues, maxEntriesPerFile,
			maxEntriesPerFile)
	}
}

// TestParseLockMalformedLine: the malformed row names the line of the top-level attribute or block
// a lock file cannot have.
func TestParseLockMalformedLine(t *testing.T) {
	valid := lockBlock("registry.terraform.io/hashicorp/aws", "5.31.0", "", dirHash)
	lines := strings.Count(valid, "\n")
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a top-level attribute": {valid + "zeta = true\nalpha = true\n", lines + 1},
		"another block":         {valid + "terraform {\n}\n", lines + 1},
		// Written before the block's closing brace, so on the line the brace was on.
		"an unknown attribute": {valid[:strings.LastIndex(valid, "}")] + "  future = \"x\"\n}\n", lines},
	} {
		if result := parseLock([]byte(testCase.data)); !result.Malformed || result.ErrorLine != testCase.line {
			t.Errorf("%s: result = %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
}

// TestSourceGrammar: the address is three parts, each in its grammar.
func TestSourceGrammar(t *testing.T) {
	for source, want := range map[string]bool{
		"registry.terraform.io/hashicorp/aws":           true,
		"registry.corp.example.com:8443/team/cloud":     true,
		"localhost/my_team/provider-2":                  true,
		"registry.terraform.io/my-org_1/a1":             true,
		"registry.terraform.io/hashicorp/my_provider":   false,
		"registry.terraform.io/hashicorp/my--provider":  false,
		"registry.terraform.io/my--org/aws":             false,
		"registry.terraform.io/_team/aws":               false,
		"registry.terraform.io/team_/aws":               false,
		"registry.terraform.io/HashiCorp/aws":           false,
		"Registry.Terraform.io/hashicorp/aws":           false,
		"registry.terraform.io:443/hashicorp/aws":       false,
		"registry.terraform.io:99999/hashicorp/aws":     false,
		"registry.terraform.io:0/hashicorp/aws":         false,
		"registry.terraform.io:08443/hashicorp/aws":     false,
		"registry.example.com:65535/team/cloud":         true,
		"a..b/team/cloud":                               false,
		"xn--bcher-kva.example/team/cloud":              false,
		"registry-.example.com/team/cloud":              false,
		"abc--def.example.com/team/cloud":               true,
		"my--registry.example.com/team/cloud":           false,
		"terraform.io/builtin/terraform":                false,
		"registry.terraform.io/builtin/terraform":       true,
		"registry.terraform.io/hashicorp/terraform-aws": false,
		"registry.terraform.io/hashicorp/aws-terraform": true,
		"hashicorp/aws":                                 false,
		"registry.terraform.io/hashicorp/aws/extra":     false,
		"registry.terraform.io//aws":                    false,
		"registry.terraform.io/hashicorp/-aws":          false,
		"registry.terraform.io/hashicorp/aws ":          false,
		"user:pass@registry.terraform.io/team/cloud":    false,
		"registry.terraform.io/team/cloud?x=1":          false,
		"-registry.terraform.io/team/cloud":             false,
		"registry.terraform.io:99999999/team/cloud":     false,
		"": false,
	} {
		if _, _, _, ok := splitSource(source); ok != want {
			t.Errorf("splitSource(%q) ok = %v, want %v", source, ok, want)
		}
	}
}

// TestVersionAndConstraintGrammar covers the forms Terraform writes and the near misses.
func TestVersionAndConstraintGrammar(t *testing.T) {
	for version, want := range map[string]bool{
		"1.2.3": true, "0.0.1": true, "1.2.3-rc.1": true, "1.2.3-beta": true,
		"v1.2.3": false, "1.2": false, "01.2.3": false, "1.2.3+build": true, "1.2.3-rc.1+local.2": true, "18446744073709551615.0.0": true, "18446744073709551616.0.0": false, "1.18446744073709551616.0": false, "1.2.18446744073709551616": false,
		"1.2.3+": false, "1.2.3+a..b": true, "1.2.3-rc..1": true, "1.2.3-.x+y.": true, "1.2.3-a_b": false, "1.2.3-": false,
		"1.2.3 ": false, "latest": false, "": false,
	} {
		if got := validVersion(version); got != want {
			t.Errorf("validVersion(%q) = %v, want %v", version, got, want)
		}
	}
	for constraints, want := range map[string]bool{
		"~> 5.0": true, ">= 4.0.0, < 6.0.0": true, "1.2.3": true, "~> 5.0, != 5.1.0": true, "": true,
		"~> 1.2.3": true, ">= 1.0.0, < 1.0.0": true, ">= 1.0.0-beta, >= 1.0.0": true,
		">= 1.0.0-beta.2, >= 1.0.0-beta.10": true, ">= 1.0.0+a, >= 1.0.0+b": true,
		"~> 1.2.0, ~> 1.2": true,
		// Not in the normalized form Terraform's lock file reader requires.
		"= 1.2.3": false, "!= 1.0.0,>= 0.9": false, ">=4.0": false, ">= 4.0": false, "~> 5": false,
		"< 6.0.0, >= 4.0.0": false, ">= 1.0.0, >= 1.0.0": false, "< 1.0.0, >= 1.0.0": false,
		">= 1.0.0, >= 1.0.0-beta": false, ">= 1.0.0-beta.10, >= 1.0.0-beta.2": false,
		"~> 1.2, ~> 1.2.0": false, ">= 01.0.0": false, ">= 4.0.0,  < 6.0.0": false,
		">= 99999999999999999999.0.0": false,
		"1.2.3+foo.bar":               true, ">= 1.2.3-rc.1+local": true, ">= 1.2.3+local, < 2.0.0": true,
		">= 1.2.3+": false, "1.2.3+a..b": true, ">= 1.2.3-rc..1": true,
		"latest": false, ">= ": false, "~> 5.0,": false, ">= 4.0 && < 6": false,
		"~> 5.0\n": false, ">= 1.0.0 // note": false,
	} {
		if got := validConstraints(constraints); got != want {
			t.Errorf("validConstraints(%q) = %v, want %v", constraints, got, want)
		}
	}
}
