# `terraform_providers`

One row per provider that a project on this host pins in its `.terraform.lock.hcl`. It is an inventory of the dependency lock file Terraform writes: which provider, at which version, under which constraints, with which checksums. It does not resolve providers, contact a registry or verify installed content, and its hashes are records from the lock file, not a verification of any installed provider. Security uses it to hunt for vulnerable or withdrawn provider versions when an advisory is published, platform teams use the range of versions and registries in use, and IT and operations use it to find providers that come from a private registry.

Core osquery has no Terraform reader.

## What a row establishes

A row records what a file states, not what a plan or apply ran. Treat it as a candidate to confirm, and confirm it with `terraform providers` or `terraform version` in that project.

- A lock file is written by `terraform init` and `terraform providers lock`. It can lag the configuration: a provider added to the configuration, or one whose constraints changed, appears only after the next init.
- `version` is the version Terraform selected and will install again from this lock file. `constraints` is the version constraint the configuration had when the lock was written, empty when the configuration had none. Neither says a provider was installed on this host.
- A project can keep its configuration, and so its lock file, in a subdirectory. Only the project root is read, so a monorepo with one root module per stack contributes nothing unless a stack sits at a recorded project's root.
- `hashes` are the checksums the lock file records for the provider version: one `zh:` ("zip hash") for each platform package the registry lists, the SHA-256 of that package's official `.zip`, hex encoded, plus `h1:` ("hash scheme 1") hashes, a SHA-256 over a package's extracted contents, base64 encoded, for the platforms Terraform has installed or locked. They are what the lock file records, not a verification of any installed provider, on this host or for any platform. Because the `h1:` hashes depend on which platforms were installed or locked, the count differs between lock files for the same version and does not by itself mean anything is wrong. Terraform's documentation notes it may introduce new hashing schemes, so a hash under a prefix this table does not recognize is recorded (`hashes_recorded = 1`) but not reported, and is counted in a `values_dropped` warning row.

A query for an advisory can therefore give a false positive for a provider the configuration no longer uses and a false negative for a project whose lock file is not at its root. `scan_complete` says the file was read in full, not that it describes what was applied.

### Comparing versions

osquery's `version_compare()` and `COLLATE version` ([osquery/sql/sqlite_version.cpp](https://github.com/osquery/osquery/blob/master/osquery/sql/sqlite_version.cpp)) do not order Terraform versions the way Terraform does when a version has a pre-release or build metadata. `version_compare('1.4.2-rc.1', '1.4.2')` is `1`, while Terraform sorts a pre-release before its release; and osquery orders `1.2.3+local` above `1.2.3`, which Terraform gives the same precedence, so a range with an inclusive upper bound of `1.2.3` misses it. Bare `MAJOR.MINOR.PATCH` versions compare correctly, so a range query is safe for them. A version with a pre-release or build metadata needs an exact match or a check with Terraform in the project.

## Sources

The table reads the projects that clients record, then one file in each project. It never walks a directory tree.

| Client | Where it records projects |
| --- | --- |
| VS Code, Code - Insiders, Cursor, Windsurf, VSCodium | the `folder` of each `workspaceStorage/*/workspace.json` under the editor's application-support directory, for the 500 most recently used records, or for a multi-root workspace the `folders` of the `.code-workspace` file the record names |
| IntelliJ IDEA and every other JetBrains IDE | the keys of `RecentProjectsManager` in `JetBrains/<product><version>/options/recentProjects.xml` under the application-support directory |
| Claude Code | the keys of `projects` in `~/.claude.json` |
| Codex | the `[projects."<path>"]` tables in `~/.codex/config.toml` |

The lists are read in that order, and the order decides which projects are dropped when the project cap is reached. The application-support directory is `~/Library/Application Support` on macOS, the account's roaming application data on Windows, and `~/.config` on Linux, plus the snap and flatpak locations for the forks that ship in those formats. The lists, their caps, the editor's workspace records and the JetBrains format are read by the same code as the [go_modules](../go_modules/README.md) table, which documents them in full: the same list that is unreadable or truncated there is a warning row here, with the same sentence.

In each recorded project the table reads `.terraform.lock.hcl` at the project root. A project without one is silent: most recorded projects are not Terraform projects, and a project list keeps directories that have since been deleted.

### What the project lists do not cover

- A project that the user never opened in one of the clients above. A Terraform project worked on only from a terminal is not listed, unless a query names it with `project_path`; see [Narrowing by project](#narrowing-by-project).
- A lock file that is not at the project root.
- A recorded project outside the account's home, on another host, or recorded as an unusable path. Each is counted in a `warning` row and not read.
- A recorded project stored somewhere other than this machine's disk: in a cloud storage provider's folder, on a network filesystem or, on Linux, a userspace filesystem such as sshfs or rclone, or with a lock file whose content is stored by a cloud provider. Such a project is counted in a `warning` row and not read, because reading it would download its content or fetch it over the network, and its content is inventoried where it is stored. A project stored the same way as the home is read.

## Columns

| Column | Content |
| --- | --- |
| `provider_source` | the provider's fully qualified address, such as `registry.terraform.io/hashicorp/aws` |
| `registry` | the registry host in the address, with a port when it has one, so a private registry can be filtered on |
| `namespace` | the namespace in the address, such as `hashicorp` |
| `provider_name` | the provider type in the address, such as `aws` |
| `version` | the version the lock selected |
| `constraints` | the version constraints the lock satisfied, such as `~> 5.0` or `>= 4.0.0, < 6.0.0`; empty when the lock records none |
| `hashes_recorded` | `1` when the lock has a `hashes` attribute that is a list with at least one entry, whether or not an entry could be used, or that is not a list at all; `0` when it has none, or an empty list |
| `hash_count` | the number of entries in the form Terraform writes, `zh:` and 64 lowercase hex digits or `h1:` and the base64 encoding of a SHA-256 digest |
| `hashes` | those entries in file order, separated by commas |
| `project_path` | the absolute path of the project directory; empty on a warning row about the user rather than one project |
| `user` | the account name, as osquery's `users` table reports it: the account whose recorded projects led to the row, and the column a `user` constraint narrows the scan by |
| `uid` | matches the `uid` of core osquery's per-user tables, for `JOIN users USING (uid)` (see "Joining with `users`"); on Windows it is only the last part of the SID, which two accounts can share |
| `user_id` | the whole SID on Windows, where `uid` is only its last part, and the uid on macOS and Linux; empty when it is in neither form |
| `scan_complete` | `1` (yes) when the project's lock file was read in full with nothing left out; `0` (no) otherwise, and on every diagnostic row |
| `warning` | empty on a provider row; on a diagnostic row, a fixed sentence for the kind of problem, followed in brackets by whichever details apply (`count=`, `limit=`, `line=`, `reason=` or `source=`), and prefixed with `.terraform.lock.hcl:` and a space when the problem is in the lock file, so `warning LIKE '.terraform.lock.hcl:%'` selects them |

### Column order

The columns run in the order `go_modules` uses: the provider a hunt filters on, the version and constraints, the project and user it was found for, what the lock records for it, and whether the project's listing is complete. `SELECT *` and fleet consoles show columns in declared order, so the values a query filters on come first and the long ones, `hashes` and `warning`, come last.

`hashes_recorded` and `hash_count` tell an absent list from an unusable one. `0` and `0` means the lock records no hashes: either it has no `hashes` list, which is what a lock written without them looks like, or the list is present and empty, which Terraform refuses and which is counted in `values_dropped`. These columns and warnings cannot tell those two apart, because `values_dropped` counts every value dropped in the lock file, from any provider and from `constraints` as well as `hashes`. `1` and `0` means `hashes` is present and nothing in it is in a form this table reports: either a list whose entries were all unusable, or a value that is not a list at all, so the file did not necessarily record any checksum. Both are counted in a `values_dropped` row, and these columns cannot tell them apart.

### What `scan_complete` means

`scan_complete`, like every yes-or-no column in this table and in core osquery, is an INTEGER: `1` means yes and `0` means no. On a provider row, `scan_complete = 1` means the table read that project's `.terraform.lock.hcl` to the end and left nothing in it out. Every diagnostic row reads `0`.

`scan_complete = 0` on a provider row means that project's own listing is short, for one of these reasons. A finding about the lock file is reported in a warning row that names the project and the file; a cap, the time budget or a cancelled query is reported in a warning row for the user:

- the lock file could not be read, is over the size cap, is a symbolic link this scan did not follow, or was refused by a safety check (a hard link, another account's ownership, or on Linux a FUSE filesystem);
- a provider block or a value was dropped, or a provider was past the per-file cap (see "How a value is checked");
- the query's row cap, byte cap or time budget, or its cancellation, stopped partway through that project.

A file that does not parse is `terraform_lock_malformed`: it lists no provider, so the project has only that warning row. A project with no lock file is not a reason: it has no rows at all.

`scan_complete` does not describe the user's other projects. A problem finding a user's projects, such as an unreadable `~/.codex/config.toml`, a project directory that could not be opened, the project cap, the time budget running out before a project was reached, or an unreadable home, is reported as a warning row for that user, with `project_path` empty. It does not change the rows of the projects that were read. So a user's inventory is complete when that user has no warning rows other than the descriptive ones (`project_outside_home`, `project_remote_origin`, `project_path_malformed`, `project_in_cloud_storage`, `project_on_network_filesystem`, `project_on_userspace_filesystem` and `workspace_records_older`), which describe what the table reads rather than something it failed to read.

Every descriptive sentence starts with "recorded project", and no other sentence does, so one predicate separates them. The users with an incomplete inventory, in a query with no `project_path` constraint, are:

```sql
SELECT DISTINCT user FROM terraform_providers
WHERE warning != '' AND warning NOT LIKE 'recorded project%';
```

### How a value is checked

A lock file is parsed as HCL with `hashicorp/hcl`, and its syntax tree is read directly: no expression is evaluated, so a variable reference, a function call or an operator is a value the parser refuses and not one it computes. A lock file is generated and contains only quoted strings and a list of them. Every value passes these checks before it reaches a column, and nothing that fails is reported altered. A provider block that fails is an entry: it is left out and counted in `entries_dropped`. A constraints string or a hash that fails is a value on a provider that is still listed: it is left out and counted in `values_dropped`.

| Checked | Rule | Failing is |
| --- | --- | --- |
| the file | valid HCL, at most 1 MiB, no `/*` comments (Terraform writes only `#` comments, and parsing slows with the square of the number of unclosed `/*`), braces and brackets nested at most 32 deep, at most 32 tokens other than names, quoted strings, `=`, commas, comments, braces and brackets, only `provider` blocks with one label at the top level, besides `module` blocks with one label, which Terraform reserves and warns about and this table skips, and no block or attribute inside a `provider` block other than `version`, `constraints` and `hashes`, which Terraform refuses | the file: `terraform_lock_malformed` or `source_too_large`; nothing is listed from it |
| `provider_source` | `host/namespace/type` in the canonical form Terraform's lock file reader requires, at most 256 bytes: lowercase; the host is a DNS name of letters, digits, dots and dashes with an optional port from 1 to 65535 other than 443; the namespace and type are letters, digits and dashes, and the namespace may also have `_`, with no leading or trailing `-` or `_`, at most 64 bytes each; no `--` in the namespace or type, or as the third and fourth characters of a host label, which Terraform's host check refuses; not a built-in provider (`terraform.io/builtin/...`) or a type starting with `terraform-`, which Terraform cannot lock. An address with non-ASCII characters, such as an internationalized registry host, which Terraform accepts and writes in Unicode, is not supported: it is counted in its own `entries_non_ascii_source` row rather than `entries_dropped`, so it is visible, and every reported value stays ASCII | an entry |
| `version` | a semantic version as Terraform writes it, `MAJOR.MINOR.PATCH` with an optional pre-release and optional build metadata (a provider from a local mirror can be `1.2.3+local`), at most 128 bytes, no leading `v`, written as one quoted string; required | an entry |
| `constraints` | empty, which Terraform reads as no constraints, or clauses in the normalized form Terraform's lock file reader requires: an operator `>`, `>=`, `<=`, `<`, `!=` or `~>` and one space, or no operator for an exact version, then a three-part version, or a two- or three-part one after `~>`, with an optional pre-release and optional build metadata; joined by a comma and a space, each once, in Terraform's order by version and then operator; at most 256 bytes, written as one quoted string | a value |
| a hash | `zh:` and 64 lowercase hex digits, or `h1:` and the canonical base64 encoding of a 32-byte digest (padding bits zero, no line breaks); at most 256 per provider. A list that is present and empty, which Terraform refuses, counts as one dropped value, and so does each element that is not a plain string | a value |
| any of the above | contains a known credential format, such as `ghp_` followed by thirty-six characters or an AWS access key id | the same as for the value |
| a repeated provider source | the first block is listed | an entry |
| providers in one file | at most 500 | `entries_truncated` |

A lock file Terraform writes passes these checks with two exceptions: a value past one of the caps under "Size caps", and a provider address with non-ASCII characters, such as an internationalized registry host, which this table does not support. Any other dropped entry or value means a hand-edited or crafted file. A lock file with a syntax error lists nothing, because a recovering parser can pair one provider's source with another's version, and a wrong row is worse than no row. Any of these marks that project's rows `scan_complete = 0`.

### Warning codes

Every warning row contains one sentence from a fixed list in `warnings.go`, followed by details in brackets, such as `[count=4]` or `[reason=denied]`. The code names below are the identifiers this documentation and the source use; the column reports the sentence, so a query selects a kind of warning with `LIKE` on the sentence's opening words, or on the `.terraform.lock.hcl:` prefix. Every warning row reads `scan_complete = 0`.

**About the project's lock file.** `project_path` names the project, and the sentence starts with `.terraform.lock.hcl:` and a space. That project's provider rows read `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `source_unreadable` | this lock file could not be read, so what it records is missing from this project's rows | `reason=`, the failure class |
| `source_too_large` | this lock file is larger than the limit this scan reads, so what it records is missing from this project's rows | `limit=`, in bytes |
| `source_link_refused` | this lock file is a symbolic link this scan did not follow, so what it records is missing from this project's rows | none |
| `project_read_refused` | a lock file in a recorded project was refused by a safety check rather than being absent, so it exists and was deliberately not read | `reason=hard_link` or `reason=owner_mismatch` |
| `source_userspace_filesystem` | a lock file in a recorded project is on a filesystem implemented in userspace, where a read may fetch its contents on demand, and was not read | `count=1` |
| `terraform_lock_malformed` | this .terraform.lock.hcl could not be parsed as a dependency lock file, so none of its providers are listed | `line=`, the line of the first syntax error, or 1 |
| `entries_dropped` | provider blocks in this lock file have a source or version outside the provider grammar, longer than this table reports, containing a known credential format, or no literal version, or repeat a source already listed, and are not listed | `count=` |
| `entries_non_ascii_source` | provider blocks in this lock file have a source address with non-ASCII characters, such as an internationalized registry host, which Terraform accepts and this table does not support, so they are not listed | `count=` |
| `values_dropped` | values in this lock file, a provider's constraints or hashes, are outside their grammar, longer than this table reports, or not literal strings, so they are not reported and the providers are listed without them | `count=` |
| `entries_truncated` | this lock file lists more providers than this scan reads, so providers past the limit are not listed | `limit=` |

**About finding the user's projects.** `project_path` is empty. Provider rows are unchanged, except that the project a `_during_home` code stopped partway through reads `scan_complete = 0`.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_list_unreadable` | the list of projects this client records could not be read, so those projects are not listed | `source=`, the client's list (`claude_json`, `codex_toml` or `jetbrains_recent`); with `reason=`, the failure class, when the file could not be read, `count=` for unreadable or unfamiliar JetBrains lists, and nothing more when `~/.claude.json` or `~/.codex/config.toml` could not be parsed |
| `project_list_truncated` | the list of projects this client records was longer than this scan will follow, so projects past the limit were not inspected | `count=`, `limit=`; `source=jetbrains_recent` when the JetBrains product directories were capped, and no source when the 1,000-project cap across every client was reached |
| `project_directory_unreadable` | project directories this account recorded could not be opened, so their lock files were not read | `count=`, `reason=`: one row per reason, such as `denied` for a directory macOS protects when `osqueryd` lacks Full Disk Access |
| `workspace_list_unreadable` | an editor's workspace list could not be read, so the projects it records are not listed | `reason=`, `source=`: `vscode_workspace`, `cursor_workspace` or `windsurf_workspace` |
| `workspace_list_truncated` | an editor's workspace list held more entries than this scan reads, so projects past the limit are not inspected | `count=`, `limit=`, `source=`: `limit=5000` for a `workspaceStorage` directory, `limit=100` for one `.code-workspace` file's folders, `limit=1000` for every workspace file's folders together |
| `workspace_record_unreadable` | workspace records exist and could not be read, so the projects they name are not listed | `count=` |
| `workspace_record_malformed` | workspace records could not be parsed, so the projects they name are not listed | `count=` |
| `appdata_undetermined` | the roaming application data location could not be determined for this account, so projects its editors record may not be listed; the conventional location was inspected instead | none |
| `appdata_redirected_outside_profile` | roaming application data for this account is redirected outside the profile, which is not inspected, so projects its editors record are not listed | none |
| `budget_exhausted_during_home` | the query budget was exhausted part way through this account, so some of its projects may not be listed | none |
| `cancelled_during_home` | the query was cancelled part way through this account, so some of its projects may not be listed | none |
| `row_limit_reached_during_home` | the query reached the number of provider rows this table returns part way through this account, so some of its providers are not listed | `limit=` |
| `output_size_reached_during_home` | the query reached the number of bytes this table returns part way through this account, so some of its providers are not listed | `limit=`, in bytes |

**About a `project_path` the query names.** Only a query with a `project_path` equality constraint gets these, one for each named path no row matches in the form the table reports. `project_path` contains the named path exactly as the query wrote it. A user's inventory is not described by them, so the incomplete-inventory query above is for a query with no `project_path` constraint. If the scan stops before it reads any account, because osquery cannot be reached, its `users` table cannot be read, or the query is cancelled first, that warning is reported once for each named path, with the path as the query wrote it as `project_path`, so the constraint does not filter it out; it does not say whether the path is inside any home.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_path_not_published_form` | the project_path this query names is not written as project_path publishes it, an absolute path with no trailing separator and no . or .. component, so no row can match it and nothing was read for it | none; `user` is empty, or each user a `user` constraint names |
| `project_path_without_rows` | no provider row matches the project_path this query names, which is inside this account's home: the directory has no .terraform.lock.hcl, or its lock file lists no providers or was not read; if a client records the directory as a project, the same query without the project_path constraint shows any warning about it | none |
| `project_path_outside_scanned_homes` | the project_path this query names is not inside the home of any account this query scanned, so nothing was read for it | none; `user` is empty, or each user a `user` constraint names |

**About a user that was not scanned.** `project_path` is empty, and the user has no provider rows. The exception is `roster_account_unnamed`, which a constrained query receives under each user it asked about, whether or not that user was scanned, because the account the roster could not name may be any of them.

| Code | Sentence | Details |
| --- | --- | --- |
| `roster_unreachable` | osquery could not be reached to list user accounts, so no account's projects were inspected | none |
| `roster_query_failed` | the osquery users table could not be read, so no account could be confirmed or ruled out | none |
| `roster_account_unnamed` | the roster returned an account with no username, so it could not be attributed or inspected and this account may be it | none |
| `account_not_inspected` | this account was not inspected; the reason gives the roster's explanation | `reason=`, the roster's reason |
| `accounts_home_unusable` | accounts with no usable home directory were not inspected; query a specific user to see which | `count=` |
| `account_not_in_roster` | no account of this name is in the roster osquery returned, so nothing was scanned for it: the name may be misspelled, the account may have been removed, or it may be one the roster does not enumerate | none |
| `home_unreadable` | this account's home directory could not be opened, so none of its projects are listed | `reason=`, the failure class |
| `budget_exhausted_before_home` | the query budget was exhausted before this account was scanned, so none of its projects are listed | none |
| `cancelled_before_home` | the query was cancelled before this account was scanned, so none of its projects are listed | none; when the query was cancelled before the roster was read, `user` is empty, or each user a `user` constraint names |
| `row_limit_reached_before_home` | the query reached the number of provider rows this table returns before this account was scanned, so none of its providers are listed | `limit=` |
| `output_size_reached_before_home` | the query reached the number of bytes this table returns before this account was scanned, so none of its providers are listed | `limit=`, in bytes |

**Descriptive: what the table reads.** `project_path` is empty. These describe the scope of the table, not a failure, so a user whose only warnings are these has a complete inventory.

| Code | Sentence | Details |
| --- | --- | --- |
| `project_outside_home` | recorded projects lie outside this account's home and were not inspected | `count=` |
| `project_remote_origin` | recorded projects are on another host rather than this filesystem and were not inspected | `count=` |
| `project_path_malformed` | recorded project locations were not usable absolute paths and were not inspected | `count=` |
| `project_in_cloud_storage` | recorded projects are stored with a cloud storage provider rather than on this machine's disk and were not read, so nothing was downloaded | `count=` |
| `project_on_network_filesystem` | recorded projects are on a network filesystem, unlike this account's home, and were not read, so nothing was read over the network | `count=` |
| `project_on_userspace_filesystem` | recorded projects are on a filesystem implemented in userspace, unlike this account's home, where a read may fetch their contents on demand, and were not read | `count=` |
| `workspace_records_older` | recorded project records older than the most recently used ones this scan reads were not inspected | `count=`, the records not read, summed across the directories one editor has; `limit=500`; `source=` |

## What reaches a column

Every column has a value from a closed set, an integer, a value checked against the provider address, version, constraints or hash grammar above, the account's name and identifiers as osquery's `users` table reports them, or the project path. Each grammar is checked when the file is parsed and again when the row is reported.

- **The project path** is the one value with no grammar, because a user names their directories. It is redacted for issuer token formats and for assignments whose option name announces a credential, and it is emptied unless it is absolute, clean and inside the home it was found in. A recorded project whose absolute path is longer than 1,024 bytes is counted in `project_path_malformed` and not read, so no row has a longer one. A directory that a user names after an opaque secret still reaches the column. The redaction and the emptying mean `project_path` is not a unique key: two projects whose paths redact to the same text, or that are both emptied, report the same value. The one exception is the three warning rows about a path a `project_path` constraint names, which contain that path as the query wrote it: it is the query writer's own text, not a byte any scanned account chose.
- **The grammars are not a guarantee against free text.** A namespace or a pre-release identifier can still be an opaque string a user chose, and only the distinctive credential formats are dropped.
- **The warning column** contains a fixed sentence the table defines for each kind of problem, integers, values from closed sets, and the file-name prefix, which is `.terraform.lock.hcl`. No parser or filesystem error text reaches it, because that text can quote the file or the path.

## Containment and reads

The lock file is read the way every file in this family of tables is: from the account's home down, one component at a time with symbolic links refused, with hard links and another account's files refused, with its size bounded, and without opening a file a cloud provider stores. [Containment and reads in the go_modules README](../go_modules/README.md#containment-and-reads) describes each rule, and they apply here unchanged:

- A recorded project outside the home is not read, and containment folds case on macOS and Windows.
- A `.terraform.lock.hcl` that is a symbolic link is followed one hop on macOS and Linux when its target is a regular file in the same home, which covers a lock file shared between checkouts; a link that is not followed, such as one to another account's file, a link to a link, or any link on Windows, is a `source_link_refused` row. A table that reads one file has nothing to report the refusal beside, so the row is always given.
- A lock file another account owns is refused and reported as `project_read_refused` with `reason=owner_mismatch`. A file owned by the home's account, or by root on POSIX or SYSTEM, Administrators or TrustedInstaller on Windows, is read, because a file the account's own sudo or a root container wrote is still that account's inventory. The account is identified by its uid on POSIX and by its whole SID on Windows, and a Windows file whose owner cannot be read is refused.
- A project in a cloud storage provider's folder, on a network or userspace filesystem the home is not on, or whose lock file's content a provider stores, is counted and not read, so reading never downloads or fetches over the network.

## Size caps

| What | Cap | When it is reached |
| --- | --- | --- |
| `.terraform.lock.hcl` | 1 MiB | the file is not read; a `source_too_large` row |
| brace and bracket nesting in one file | 32 | the file is not parsed; a `terraform_lock_malformed` row |
| tokens in one file other than names, quoted strings, `=`, commas, comments, braces and brackets | 32 | the file is not parsed, because the parser can recurse on each one and running out of stack ends the extension; a `terraform_lock_malformed` row |
| providers from one file | 500 | the rest of the file is not listed; an `entries_truncated` row, and the file's rows are incomplete |
| hashes per provider | 256 | the rest are not listed; counted in `values_dropped` |
| provider rows in one query, one per provider per project | 20,000 | the user being read stops: the project it stops in keeps the rows that fit, marked incomplete, a `row_limit_reached_during_home` row reports it, and each user after it gets a `row_limit_reached_before_home` row |
| bytes of provider rows in one query, each row measured as the table reports it, its column names and its values after redaction, at the most they take as a JSON object | 32 MiB | as for the row cap, reported as `output_size_reached_during_home` and `output_size_reached_before_home`; when both caps are spent at once, both are reported |
| `~/.claude.json` | 4 MiB | the list is not read; a `project_list_unreadable` row |
| `~/.codex/config.toml`, each `workspace.json`, each `recentProjects.xml`, each `.code-workspace` | 1 MiB | the file is not read; a `project_list_unreadable` row for `config.toml` or a `recentProjects.xml`, or a `workspace_record_unreadable` count for a `workspace.json` or a `.code-workspace` |
| a recorded project's absolute path | 1,024 bytes | the project is counted in `project_path_malformed` and not read |
| recorded projects per account, counting each distinct directory once across every client | 1,000 | projects past the cap are not inspected; a `project_list_truncated` row |
| `workspaceStorage` records read per editor | 500, the most recently modified directories | older records are not read; a descriptive `workspace_records_older` row |

The caps bound the extension's work; they are not set to fit a log pipeline. `hashes` is most of a row: a provider locked for every platform reports about 1.5 KB of them. A query writer concerned about a transport limit or the volume reaching a SIEM can leave `hashes` out of the select list, and a scheduled query in osquery's default differential mode logs only the rows added or removed since its last run. Diagnostic rows are kept whatever the row and byte caps, so that a stopped scan still says what it missed.

## Query budget

One time budget covers every account in a query, set by `MACADMINS_EXTENSION_WALK_TIMEOUT` and 60 seconds by default. An account the budget does not reach gets a row saying so rather than no rows. The budget is cooperative: it is checked before each list read, directory probe and file read, and it does not interrupt an operation already under way. A read that blocks, such as one on a hung network mount, holds the query until it returns.

## Accounts that share a home

Two accounts in osquery's `users` table can have the same home directory, such as `root` and `daemon` on macOS. The table scans a home once for each identity that has it, the uid on macOS and Linux or the SID on Windows, and reports that scan's rows under every account with the same identity and home; accounts with different identities are scanned separately, because each read is judged against the account it is for. A home already scanned in full is reused for the next account that shares it and its identity before the caps and the deadline are consulted, as long as its rows fit what the caps have left; a scan a cap stopped is not reused, and the next account sharing the home is told the cap was reached before its scan. [Accounts that share a home in the go_modules README](../go_modules/README.md#accounts-that-share-a-home) gives the details, which are the same.

## Narrowing by user

`WHERE user = 'alice'` reaches the table as an equality constraint and only that account is read. A query that mixes `=` with another operator on `user` reads every account and lets SQLite filter. A requested account that the roster does not contain gets an `account_not_in_roster` row. `user = ''` selects the rows that belong to no account, such as `accounts_home_unusable`, so it reads every account.

## Narrowing by project

`WHERE project_path = '/Users/alice/code/infra'` reaches the table as an equality constraint, and only the named directory is read. No client's list is read, so a project opened only from a terminal, which no list records, is listed when it is named. A home that contains none of the named paths is not opened. A named path goes through the checks a recorded project does: containment in the home, the 1,024-byte path cap, the storage checks, and the caps on rows and bytes.

- Only the reported form matches. SQLite still compares each row's `project_path` with the literal, so the literal has to be what the column reports: absolute, clean, with no trailing separator, using the roster's spelling of the home in its exact case, on Windows without a `\\?\` or `\\.\` prefix, and unchanged by redaction.
- Rows about the user, such as an unreadable list, have an empty `project_path`, so a `project_path` constraint drops them. `project_path = ''` selects exactly those rows, so it reads every list.
- A finding about the named project's lock file keeps its `project_path`, so it is returned with the project's rows.
- A named path in the reported form that no row matches gets a warning row that contains the path exactly as the query wrote it, so the filter keeps it: `project_path_without_rows` under each account whose home contains the path and has no row at it, and `project_path_outside_scanned_homes` for any other path. A path not written in the reported form gets `project_path_not_published_form`. A path that redaction would change, or one longer than 1,024 bytes, gets no row and is not read for.
- Equality only, and all of it or none, as for `user`.

### `IN` lists on osquery before 5.24.1

`user` and `project_path` are declared with `OptimizedColumn`, so `WHERE user IN ('alice', 'bob')` reaches the generator as one call with every value, and the caps and the budget apply to the query as a whole. osquery before 5.24.1 ([osquery#9230](https://github.com/osquery/osquery/pull/9230)) drops that list when it runs the table again for the same query plan, which happens when the table is the inner side of a join that rescans it. Every scan after the first then reads as unconstrained: only recorded projects are read, and roster findings carry no `user`, so a named project that no client records, and a finding under a requested account, are missing from those scans. On those versions, use `=` rather than `IN` on the inner side of such a join, or run osquery 5.24.1 or later. The join with `users` below scans this table once, as the outer loop, and is not affected.

## Joining with `users`

Put this table first and join with `LEFT JOIN`. SQLite keeps the left side of a `LEFT JOIN` as the outer loop, so the table is scanned once, and every row of the table is kept, including the diagnostic rows about no single account, such as `accounts_home_unusable`, which have no `uid`:

```sql
SELECT u.username, u.description, t.*
FROM terraform_providers t LEFT JOIN users u USING (uid);
```

On Windows, `uid` is the last component of the SID, which two accounts can share, so join on the whole SID, which `user_id` has and osquery's `users` table reports as `uuid`:

```sql
SELECT u.username, u.description, t.*
FROM terraform_providers t LEFT JOIN users u ON u.uuid = t.user_id;
```

A plain `JOIN` also scans once, and drops the rows that have no `uid`: `uid` is declared so that osquery does not index it, so SQLite reads the table once and matches `uid` itself, as in [go_modules](../go_modules/README.md).

## Example queries

Every project that pins a version of a provider an advisory names, with the file's completeness so a reader knows what to trust:

```sql
SELECT user, project_path, provider_source, version, scan_complete
FROM terraform_providers
WHERE provider_source = 'registry.terraform.io/hashicorp/aws' AND version IN ('5.31.0', '5.31.1');
```

The range of versions of one provider in use, without the long `hashes` column:

```sql
SELECT version, COUNT(DISTINCT project_path) AS projects
FROM terraform_providers
WHERE provider_source = 'registry.terraform.io/hashicorp/aws'
GROUP BY version ORDER BY projects DESC;
```

Providers that do not come from the public registry, which is where a private or mirrored provider shows up:

```sql
SELECT DISTINCT registry, namespace, provider_name FROM terraform_providers
WHERE registry != '' AND registry != 'registry.terraform.io';
```

Providers pinned with no usable checksums, which Terraform cannot verify on the next init:

```sql
SELECT user, project_path, provider_source, version FROM terraform_providers
WHERE provider_source != '' AND hash_count = 0;
```

One project, including one no client recorded:

```sql
SELECT provider_source, version, constraints, scan_complete, warning FROM terraform_providers
WHERE project_path = '/Users/alice/code/infra';
```
