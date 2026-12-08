// Package terraform_providers implements the terraform_providers table: one row per provider a
// project on this host pins in its .terraform.lock.hcl.
//
// It is an inventory of the dependency lock file Terraform writes. It does not resolve providers
// or contact a registry, and its hashes are records from the lock file, not a verification of
// any installed content.
//
// A row establishes what a lock file states, not what a plan or apply ran: the lock file is
// written by `terraform init`, can lag the configuration, and a project can use a different
// lock file in another directory. A row is therefore a candidate for a provider advisory, to
// confirm with terraform in that project, rather than proof that the version is in use.
//
// Core osquery has no Terraform reader.
//
// Credential handling. Every column has a value from a closed set, an integer, a value checked
// against the provider address, version, constraint or hash grammar, the account's name and
// identifiers as osquery's users table reports them, or the project path. The project path is the
// one value with no grammar, because a user names their directories; it is redacted for known
// token formats and credential-named assignments and must be absolute, clean and inside the home
// it was found in, or it is emptied. A directory a user names after an opaque secret still
// reaches the column, which the table README states. A value containing a known credential
// format is dropped at parse time. The warning rows about a path a project_path constraint names
// contain that path as the query wrote it: the query writer's text, not a byte a scanned account
// chose.
package terraform_providers

import (
	"context"
	"strconv"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// TerraformProvidersColumns returns the table schema. The columns run in the order go_modules
// uses: the provider, the project and user it was found for, what the lock file records for it,
// and whether the project's listing is complete.
func TerraformProvidersColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		// The provider's fully qualified address, and its parts: the registry host, the namespace
		// and the type.
		table.TextColumn("provider_source"),
		table.TextColumn("registry"),
		table.TextColumn("namespace"),
		table.TextColumn("provider_name"),
		// The version the lock selected, and the constraints it satisfied, empty when the lock
		// records none.
		table.TextColumn("version"),
		table.TextColumn("constraints"),
		// 1 when the lock has a hashes list with at least one entry. hash_count is the number of
		// entries in the form Terraform writes, `zh:` and `h1:`, and hashes lists them separated
		// by commas. recorded = 1 with a count of 0 is a list this table could not use.
		table.IntegerColumn("hashes_recorded"),
		table.IntegerColumn("hash_count"),
		table.TextColumn("hashes"),
		table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn()),
		table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn()),
		// Matches the uid of core osquery's per-user tables, so `JOIN users USING (uid)` works. On
		// Windows osquery fills it with the last part of the SID, which two accounts can share;
		// user_id is the whole SID. OptimizedColumn alone keeps osquery from indexing it, as
		// --extensions_default_index does a column with no options: the scan does not narrow by
		// uid, so an index would make `JOIN users USING (uid)` one full scan per users row, where
		// SQLite otherwise matches uid after one scan.
		table.BigIntColumn("uid", table.OptimizedColumn()),
		// The whole SID on Windows, where uid is only its last part, and the uid on macOS and Linux.
		table.TextColumn("user_id"),
		// 1 when the project's lock file was read in full. 0 on every diagnostic row.
		table.IntegerColumn("scan_complete"),
		table.TextColumn("warning"),
	}
}

// TerraformProvidersGenerate generates the table's rows.
func TerraformProvidersGenerate(ctx context.Context, queryContext table.QueryContext,
	socketPath string) ([]map[string]string, error) {
	return generate(ctx, queryContext,
		utils.SocketClienter(socketPath))
}

// generate is TerraformProvidersGenerate with the osquery client injected, so tests drive it
// through a mock. main.go registers the table through utils.RecoverPanics, so a panic here
// becomes an error for the query rather than ending the extension process.
func generate(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	userFilter, pathFilter := projectscan.Filters(queryContext)
	found := scanner.DiscoverAll(ctx, clienter, userFilter, pathFilter)
	rows := make([]map[string]string, 0, len(found))
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	return rows, nil
}

// allowedSourceFiles is the closed set checked before a row is reported: the file a warning is
// about. Its one value comes from a constant in this package, and the check makes that a fact rather
// than a claim.
var allowedSourceFiles = map[string]struct{}{lockFile: {}}

// publish converts a row to the strings osquery receives, applying each column's rule.
func publish(r row) map[string]string {
	// Each provider column is checked again against its grammar, which the parser already
	// applied, so its form is a fact at the point the row is reported. The columns every table of
	// this kind shares follow the rules in projectscan.PublishBase.
	published := projectscan.PublishBase(r, warnSentences, allowedSourceFiles)
	registry, namespace, name, validSource := splitSource(r.Entry.Source)
	if validSource {
		published["provider_source"] = r.Entry.Source
		published["registry"], published["namespace"], published["provider_name"] = registry,
			namespace, name
	} else {
		published["provider_source"], published["registry"] = "", ""
		published["namespace"], published["provider_name"] = "", ""
	}
	published["version"], published["constraints"] = "", ""
	if validVersion(r.Entry.Version) {
		published["version"] = r.Entry.Version
	}
	if validConstraints(r.Entry.Constraints) {
		published["constraints"] = r.Entry.Constraints
	}
	hashes := publishedHashes(r.Entry.Hashes)
	published["hashes_recorded"] = utils.BoolToIntString(r.Entry.HashesRecorded)
	published["hash_count"] = strconv.Itoa(len(hashes))
	published["hashes"] = strings.Join(hashes, ",")
	return published
}

// publishedHashes returns the hashes that are in the form the parser accepted.
func publishedHashes(hashes []string) []string {
	valid := make([]string, 0, len(hashes))
	for _, hash := range hashes {
		if validHash(hash) {
			valid = append(valid, hash)
		}
	}
	return valid
}
