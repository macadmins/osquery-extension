package redact

import (
	"strings"
	"testing"
)

// TestContainsDistinctiveToken: the narrow check matches the distinctive credential formats and
// not the ordinary names the broad sk- and gitlab- patterns catch, and everything it matches,
// String also redacts, so the two patterns cannot drift apart in the unsafe direction.
func TestContainsDistinctiveToken(t *testing.T) {
	credentials := []string{
		"example.com/ghp_" + strings.Repeat("a", 36),
		"github_pat_" + strings.Repeat("b", 30),
		"glpat-" + strings.Repeat("c", 20),
		"xoxb-" + strings.Repeat("1", 12),
		"sk-proj-" + strings.Repeat("d", 24),
		"sk-ant-" + strings.Repeat("e", 24),
		"example.com/acme/sk-proj-" + strings.Repeat("h", 24),
		"AKIA" + strings.Repeat("F", 16),
		"AIza" + strings.Repeat("g", 35),
	}
	for _, value := range credentials {
		if !ContainsDistinctiveToken(value) {
			t.Errorf("ContainsDistinctiveToken(%q) = false, want true", value)
		}
		if String(value) == value {
			t.Errorf("String(%q) left a distinctive format unredacted", value)
		}
	}
	for _, value := range []string{
		"github.com/acme/sk-payments-service-client",
		"github.com/acme/gitlab-ci-pipeline-exporter-tools",
		"github.com/acme/task-management-service-client",
		"github.com/acme/task-proj-" + strings.Repeat("i", 24),
		"github.com/acme/disk-ant-" + strings.Repeat("j", 24),
		"golang.org/x/sys",
	} {
		if ContainsDistinctiveToken(value) {
			t.Errorf("ContainsDistinctiveToken(%q) = true for an ordinary name", value)
		}
	}
}

// TestDistinctiveMarkersMatchThePattern: the marker pre-check gives the pattern's answer for every
// alternative, at the start, middle and end of a value, and for values near each marker.
func TestDistinctiveMarkersMatchThePattern(t *testing.T) {
	samples := []string{
		"ghp_" + strings.Repeat("a", 20), "gho_" + strings.Repeat("a", 20),
		"ghu_" + strings.Repeat("a", 20), "ghs_" + strings.Repeat("a", 20),
		"ghr_" + strings.Repeat("a", 20), "github_pat_" + strings.Repeat("b", 20),
		"glpat-" + strings.Repeat("c", 20), "xoxa-" + strings.Repeat("1", 10),
		"xoxp-" + strings.Repeat("1", 10), "xoxr-" + strings.Repeat("1", 10),
		"xoxs-" + strings.Repeat("1", 10), "sk-ant-" + strings.Repeat("e", 20),
		"sk-proj-" + strings.Repeat("d", 20), "AKIA" + strings.Repeat("F", 16),
		"ASIA" + strings.Repeat("F", 16), "AIza" + strings.Repeat("g", 35),
		"eyJa.eyJb.c", "ghp_short", "xoxq-" + strings.Repeat("1", 10), "sk-" + strings.Repeat("d", 24),
		"AKIA" + strings.Repeat("f", 16), "eyJa.eyJb", "", "lodash",
	}
	for _, sample := range samples {
		for _, value := range []string{sample, "x/" + sample, sample + "/x", "a" + sample} {
			if got, want := ContainsDistinctiveToken(value), distinctiveTokenRe.MatchString(value); got != want {
				t.Errorf("ContainsDistinctiveToken(%q) = %v, the pattern says %v", value, got, want)
			}
		}
	}
}
