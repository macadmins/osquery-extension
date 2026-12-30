package js_packages

import "github.com/macadmins/osquery-extension/pkg/projectscan"

// warnCode is the scan's finding code, which this table extends with its own.
type warnCode = projectscan.Code

// The warning column contains a sentence chosen from a closed catalog plus integers and values
// from closed sets, and nothing else. pkg/projectscan owns the codes for the account roster, the
// project lists, storage and the output caps, and this file adds the ones for what the lockfile
// and install record parsers find. The codes for conditions the go_modules and terraform_providers
// tables report too, such as a truncated file or a dropped value, keep their names.
const (
	warnLockfileMalformed     warnCode = "js_lockfile_malformed"
	warnLockfileUnsupported   warnCode = "js_lockfile_version_unsupported"
	warnLockfileTabAmbiguous  warnCode = "js_lockfile_tab_ambiguous"
	warnLockfileFormUnmodeled warnCode = "js_lockfile_form_unmodeled"
	warnManifestMalformed     warnCode = "js_manifest_malformed"
	warnEnginesUnchecked      warnCode = "js_dev_engines_range_unchecked"
	warnBinaryBunLockfile     warnCode = "bun_lockb_unsupported"
	warnEntriesTruncated      warnCode = "entries_truncated"
	warnWorkspacesTruncated   warnCode = "js_workspace_patterns_truncated"
	warnEntriesDropped        warnCode = "entries_dropped"
	warnValuesDropped         warnCode = "values_dropped"
	warnCommentUnchecked      warnCode = "js_lockfile_comment_unchecked"
	warnPnpmModulesUnread     warnCode = "pnpm_modules_unread"
	warnPnpScriptUnread       warnCode = "pnp_script_unread"
	warnPnpDataMissing        warnCode = "pnp_data_missing"
	warnCorepackElsewhere     warnCode = "corepack_folder_stored_elsewhere"
)

// warnSentences has the one sentence each code renders as: the scan's, worded for packages,
// and this table's own.
var warnSentences = projectscan.Catalogue(warnVocabulary, ownWarnSentences)

// warnVocabulary words the scan's sentences for packages.
var warnVocabulary = projectscan.Vocabulary{
	Row:   "package row",
	Rows:  "package rows",
	Items: "packages",
	File:  "lockfile or install record",
	Files: "lockfiles and install records",
	Sources: "package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock or " +
		"install record",
	Unread: "its lockfiles and install records list no packages or were not read",
}

// ownWarnSentences has the sentences this table defines, each of its own codes and the scan's
// codes it words for itself, every one of which the README's warning tables document.
var ownWarnSentences = map[warnCode]string{
	warnLockfileMalformed: "this lockfile or install record could not be parsed as the format " +
		"its name says, so none of its packages are listed",
	warnLockfileUnsupported: "this lockfile or install record declares a format version this " +
		"table does not read, so none of its packages are listed",
	warnLockfileTabAmbiguous: "this lockfile or install record has a tab that Yarn's readers " +
		"do not read the same way, or a YAML explicit key in a form this table does not read in a " +
		"Yarn file, so which packages the package manager reads from it cannot be established " +
		"and none of its packages are listed",
	warnLockfileFormUnmodeled: "this Yarn Classic lockfile has a line that neither Yarn nor " +
		"npm writes there, which Yarn can read differently from this table, or this Yarn Berry lockfile has " +
		"leading comments that end in Classic's marker comment, a non-empty " +
		"dependencies map on its key's line, a quoted header that decodes with a space or a tab " +
		"at its start, a directive or document start marker before its content, a document " +
		"end marker after it, a value on " +
		"the line after its key, a line deeper than a key whose value is a plain scalar, " +
		"a field the table reads with no value, an anchor, alias or " +
		"tag, a block scalar, a flow-collection key, an " +
		"explicit key inside a flow collection, an entry or __metadata written as a flow " +
		"collection or a sequence, two entries with one resolution, of which Yarn keeps the last, a " +
		"__metadata version outside the lockfile version grammar, a " +
		"__metadata with no version, or a line " +
		"that nests flow collections more than 128 deep, or this .yarn-state.yml has leading " +
		"comments that end in Classic's marker comment or a locator with an unpaired UTF-16 " +
		"surrogate escape, or this pnpm record of the optional " +
		"packages it skipped is a flow mapping that is not strict JSON, repeats a key, has a " +
		"line break between a key and its colon or has an unpaired UTF-16 surrogate escape in a " +
		"key or a skipped path, or has a skipped list pnpm reads and never writes, null, a " +
		"string or one with an item that is not a string, or has no key, " +
		"or this pnpm lockfile, pnpm install record, pnpm's record of the optional packages it skipped or " +
		".yarn-state.yml has a line " +
		"outside the forms the table's scanner models, one js-yaml reads or one it refuses for " +
		"another reason than a tab in indentation, a bad escape or a repeated key, such as a " +
		"directive, a document marker, a tab in indentation before a value js-yaml reads there, " +
		"on a document's first line or in .yarn-state.yml, a value on the line after its key where the writer writes it on the " +
		"key's line, a line no open collection takes, an anchor, " +
		"alias or tag, a block scalar where a value is read, a quoted scalar or flow collection " +
		"that runs on to the next line, a line that nests flow collections more than 128 deep, " +
		"a line that starts with a flow collection or a " +
		"flow-collection key, a line js-yaml folds into a plain scalar, a field, entry or item at " +
		"another column than the writer's, a scalar or sequence where the writer writes a " +
		"mapping, a snapshot that is null or a scalar, a repeated locator or locations key, of " +
		"which Yarn keeps the last, a .yarn-state.yml version other than 1, or a __metadata " +
		"with no version, other than a later version in the lockfile version grammar, an " +
		"entry with no locations or a location item that is no " +
		"string, a plain lockfileVersion that starts like a number and is outside the lockfile " +
		"version grammar or, other than the 5 to 5.4 pnpm writes plain, has a major of 5, 6 or " +
		"9, a plain mapping key js-yaml can read as a number, a boolean, a null or " +
		"a timestamp, or the merge key <<, a package entry's name or version or a resolution " +
		"field whose value js-yaml reads as null, a boolean, a number or a timestamp, such as " +
		"name: null or repo: null, which pnpm passes over or tests for truth, " +
		"a package or snapshot key whose parentheses do not " +
		"balance, a --- with content after it, or a dev, requiresBuild or " +
		"patched value, or an optional value before lockfile version 9.0, that is no YAML boolean " +
		"or null, or this Plug'n'Play state repeats a package name or a reference in one, or a " +
		"dependency name in a workspace's dependencies, of which Yarn keeps the last, or has a " +
		"pair or alias of more than two elements, of which Yarn reads the first two, or has a name, " +
		"reference, information, dependency, ignore pattern, fallback list or location list in another " +
		"form Yarn's loader reads and its writer " +
		"does not write, or has a package location that is absent or is not a path that starts " +
		"with ./ or ../ and ends with /, the only form Yarn writes, or has an " +
		"unpaired UTF-16 surrogate escape, or this .pnp.data.json starts with a byte order mark, " +
		"or this .pnp.cjs object literal has a // comment that a carriage " +
		"return, U+2028 or U+2029 ends before more of its line, or this .pnp.cjs object " +
		"literal has a comma right after an object's or array's opening bracket or another comma, " +
		"or this npm lockfile has a form npm's writer does not emit, such as a byte order mark, a " +
		"key repeated in an object, a value of another type than the writer's, an escape " +
		"JSON.stringify does not write, a number in another form than JavaScript writes, a link " +
		"with other members than resolved and link, a packages or dependencies its version does " +
		"not have, a patch record outside a version 4 lockfile and npm's version 3 hidden lockfile, " +
		"or a root entry or a dependencies in npm's hidden lockfile, or more keys open at once than " +
		"the check of its form compares, or has a lockfileVersion written with a fraction or an " +
		"exponent, or a lockfileVersion that is neither a number nor null, or none or a null one in " +
		"npm's hidden lockfile, or a top level that is neither an object nor null, or the runs of " +
		"seven <, = and > that npm reads as a merge conflict, or an unpaired UTF-16 surrogate escape " +
		"in the key or entry of the project, a workspace member or a link target, or a link flag on " +
		"such an entry, or a link whose target is another link entry, or a package at a store " +
		"directory's own path, or a packages key or a link's resolved that is not a relative " +
		"path as npm writes it, such as ./x, x/ or a/../b, or this Bun " +
		"lockfile has a form no Bun writer emits, such as a comment, a byte order mark, a key out " +
		"of the writer's order, of another case or repeated, a value of another type than the " +
		"writer's, an escape it does not write, a packages entry with other elements than its " +
		"kind has, a packages key that is not a path of package names, a lockfileVersion " +
		"written with a fraction or an exponent, or a form Bun's " +
		"JSON reader reads and JSON does not, such as a single-quoted string or text after the " +
		"top-level object, or nests deeper than 128 levels, or repeats a workspace name, or has an " +
		"overrides or catalog value, a workspace dependency range or an override key whose " +
		"parse by Bun this table does not decide, or a catalog name past the declared-name cap, " +
		"or has a workspace version that is not a semantic version this " +
		"table reads, or a member workspace at lockfile version 0 or with a name longer than 214 " +
		"bytes, or a packages entry under a member's name that is another workspace or a file: " +
		"path, or a workspace: entry under another key for a member a root " +
		"dependency's name took, or for a member the declared-name cap leaves unmatched, or a key " +
		"under ./ that such a member's dependency binds to, or a required peer whose name a member " +
		"has or has a registry entry of another package than the entry at the key the tree " +
		"gives, or whose range, a catalog: one's entry included, has a :, a / or an " +
		"escape and does not start with workspace:, or entries whose required dependencies take " +
		"the check of where Bun binds them past its work cap, or two packages entries of one " +
		"package that differ in more than bundled and optionalPeers, or, from lockfile version 2, " +
		"a registry entry with an integrity this table does not take or with a registry URL and " +
		"no integrity, or this npm, pnpm or Bun lockfile or " +
		"pnpm install record declares a dependency name longer than 214 bytes, or, in a Bun " +
		"lockfile, outside the npm name grammar, or this .corepack is JSON that is neither an " +
		"object nor null, or this npm lockfile, Plug'n'Play state or .corepack is JSON nested " +
		"deeper than 128 levels, or this lockfile or install record has a byte sequence that is not UTF-8, " +
		"so which packages the package manager reads from it cannot be " +
		"established and none of its packages are listed",
	warnManifestMalformed: "this package.json could not be read as a JSON object or array, because " +
		"Corepack refuses it or it nests objects and arrays deeper than this table reads, so the " +
		"package manager it pins is not listed",
	warnEnginesUnchecked: "this package.json's devEngines.packageManager version is a range " +
		"this table does not evaluate, so whether Corepack accepts the package manager pinned " +
		"here is not established, and it is listed or left out as if Corepack did",
	warnBinaryBunLockfile: "recorded projects have a binary bun.lockb, which this table does " +
		"not read: the packages of a bun.lock beside it are listed, and a project with only a " +
		"bun.lockb lists none",
	warnEntriesDropped: "entries in this lockfile, install record or package.json have a name " +
		"or version " +
		"outside the npm package grammar, longer than this table reports, containing a known " +
		"credential format, or no semantic version, pin a package manager Corepack does not " +
		"install, have a key or value with an unpaired UTF-16 surrogate escape, are not " +
		"structured as the format writes an " +
		"entry, or are nested deeper than this scan reads, and are not listed",
	warnValuesDropped: "values in this lockfile, install record or package.json, a package's " +
		"resolved location or integrity record, are outside their grammar, longer than this table " +
		"reports, or contain a known credential format, a query, a password or a user name " +
		"other than git, so they are not reported, and the packages are listed without them; a " +
		"location's kind and host are still reported when they pass their checks",
	warnCommentUnchecked: "lines in this lockfile or install record have a comment after " +
		"their content, which pnpm and Yarn never write, and the comments are not read the way " +
		"pnpm and Yarn read them, so the packages listed from it can be incomplete or misread",
	warnEntriesTruncated: "this lockfile or install record lists more packages or declared " +
		"names than this scan reads, so packages past the limit are not listed, or are listed " +
		"with relationships that can be incomplete, or, in a Yarn Classic file, an entry that a " +
		"later entry replaces can still be listed",
	warnWorkspacesTruncated: "this lockfile's workspace patterns are more than this scan " +
		"reads, include an extglob or POSIX class it does not read, or are longer than it matches " +
		"against the lockfile's paths, so a workspace member they name can be listed as a package, " +
		"or a local package they exclude can be left out",
	warnPnpmModulesUnread: "pnpm's record of the optional packages it skipped is missing or " +
		"could not be read in full, so the packages this install record lists can include ones " +
		"pnpm did not install",
	warnPnpScriptUnread: "the .pnp.cjs beside this install record could not be read or " +
		"parsed, so whether Yarn loads the packages this file lists, rather than a state the " +
		"script embeds, cannot be established",
	warnPnpDataMissing: "this .pnp.cjs loads its packages from a .pnp.data.json beside it, " +
		"which is missing, so the packages Yarn would load cannot be listed",
	warnCorepackElsewhere: "this Corepack folder, or a package manager or version directory in " +
		"it, is stored with a cloud storage provider, or on a network or userspace filesystem " +
		"unlike this account's home, and that directory was not read, so the package manager " +
		"versions in it are not listed",
}
