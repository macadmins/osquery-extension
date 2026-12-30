package projectscan

import (
	"context"
	"sort"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
)

// DiscoverHome lists the rows for every recorded project of one account. Each project's rows
// carry their own scan_complete, and a problem finding the projects is a warning row for the
// account. remaining is what the query can still return.
//
// pathFilter is the set of paths a `project_path =` constraint names, or nil. With one, the
// named paths inside this home are the projects, and no list is read; a home that contains none
// of them is not opened at all.
func (scan Scanner[E, P, F]) DiscoverHome(ctx context.Context, account fsscan.UserHome,
	deadline time.Time, remaining, limits Limits, pathFilter map[string]struct{}) []Row[E, P] {
	home, owner := account.Path, account.OwnerID()
	seams := scan.seams()
	var out []Row[E, P]
	note := func(w Warning) { out = append(out, Row[E, P]{Home: home, Warning: w}) }

	// A string comparison, before anything is opened.
	var named []string
	if pathFilter != nil {
		for path := range pathFilter {
			if namedPathIn(home, path) {
				named = append(named, path)
			}
		}
		if len(named) == 0 {
			return nil
		}
		sort.Strings(named)
	}

	// The home is opened once, by the same probe as a project, with symlinks refused. A home this
	// process cannot open, such as root's when osqueryi runs as a user, would otherwise produce
	// one row per client list, each saying the list could not be read; one row says what an
	// operator needs, that the account was not inspected. mcp_servers makes the same check.
	//
	// Where the home is stored also decides which projects count as stored elsewhere. A home on a
	// network filesystem, as in many managed fleets, is where its user works, and its client lists
	// are read there anyway, so its projects on that kind of filesystem are read too.
	homeStorage := fsscan.ClassifyError(seams.ProbeProject(home, "."))
	switch homeStorage {
	case fsscan.ClassNone, fsscan.ClassNetworkFilesystem, fsscan.ClassUserspaceFilesystem:
	default:
		note(Warning{Code: WarnHomeUnreadable, Class: homeStorage})
		return out
	}

	collector := devclients.NewCollector(home, devclients.MaxProjects)
	// Projects, and .code-workspace files, stored somewhere other than this machine's disk,
	// counted by the class that said so: a cloud provider's folder or content, a network
	// filesystem or a userspace one.
	storedElsewhere := map[fsscan.ErrClass]int{}
	if pathFilter != nil {
		// A named path goes through the same containment and caps a recorded one does.
		for _, path := range named {
			collector.Add(path, devclients.OriginQuery, false)
		}
	} else if !scan.AddRecordedProjects(ctx, account, homeStorage, deadline, collector,
		storedElsewhere, note) {
		return out
	}

	refusals := collector.Refusals()
	if refusals.Outside > 0 {
		note(Warning{Code: WarnProjectOutsideHome, Count: refusals.Outside})
	}
	if refusals.Remote > 0 {
		note(Warning{Code: WarnProjectRemoteOrigin, Count: refusals.Remote})
	}
	if refusals.Malformed > 0 {
		note(Warning{Code: WarnProjectMalformed, Count: refusals.Malformed})
	}
	if refusals.Truncated {
		note(Warning{Code: WarnProjectListTruncated, Count: len(collector.Projects()),
			Limit: devclients.MaxProjects})
	}

	// Sorted by path, so the row order depends on the filesystem rather than on which client
	// recorded a project first.
	projects := append([]devclients.Project(nil), collector.Projects()...)
	sort.Slice(projects, func(i, j int) bool { return projects[i].Rel < projects[j].Rel })
	var used Limits
	observed := 0
	// halted is set when the project loop stopped early, for a cap, the time budget or a
	// cancellation, so no home rows follow.
	halted := false
	// Project directories that exist and could not be opened, counted by why, so a directory
	// macOS denies without Full Disk Access is one count rather than a row for each source file
	// that was never reached.
	dirUnreadable := map[fsscan.ErrClass]int{}
	for _, project := range projects {
		// The checks run in order of cost, each at the first point it can be answered. The
		// cloud-folder rule is a string comparison on the recorded path.
		if seams.UnderCloudStorage(project.Rel) {
			storedElsewhere[fsscan.ClassCloudPlaceholder]++
			continue
		}
		if !fsscan.BudgetRemains(ctx, deadline) {
			note(Warning{Code: budgetCode(ctx)})
			halted = true
			break
		}
		// One directory open per project. A network mount is decided here, before any file in
		// it is opened. A missing or symlinked directory is skipped too, with the same silence
		// the file reads would give it, and any other failure to open it is counted once by
		// class rather than left for each read.
		switch storage := fsscan.ClassifyError(seams.ProbeProject(home, project.Rel)); {
		// A directory a provider holds, which on Windows the probe reports from its reparse
		// point, is counted with the cloud folders rather than as unreadable.
		case storage == fsscan.ClassCloudPlaceholder:
			storedElsewhere[storage]++
			continue
		case storage == fsscan.ClassNetworkFilesystem && homeStorage != storage:
			storedElsewhere[storage]++
			continue
		case storage == fsscan.ClassUserspaceFilesystem && homeStorage != storage:
			storedElsewhere[storage]++
			continue
		case storage == fsscan.ClassAbsent, storage == fsscan.ClassRefusedPath:
			continue
		case storage != fsscan.ClassNone && storage != fsscan.ClassNetworkFilesystem &&
			storage != fsscan.ClassUserspaceFilesystem:
			dirUnreadable[storage]++
			continue
		}
		files := make([]sourceFile[F], len(scan.Files))
		dirs := sourceDirs{project: project.Rel, homeStorage: homeStorage, probed: map[string]error{},
			probe:   func(rel string) error { return seams.ProbeProject(home, rel) },
			proceed: func() bool { return fsscan.BudgetRemains(ctx, deadline) }}
		stopped, partial, read := false, false, len(scan.Files)
		for index, file := range scan.Files {
			// Checked before each file rather than each project, so one project's second file
			// is not read after the budget has run out. What the first file yielded is still
			// listed, marked incomplete, because the project's other file was not read, and so
			// is any row Build makes from the noted inputs of a stop before the first file.
			proceed, unread := dirs.check(file)
			if !proceed {
				note(Warning{Code: budgetCode(ctx)})
				stopped, partial, read = true, true, index
				break
			}
			if unread != nil {
				files[index] = scan.unreadDir(unread)
			} else {
				files[index] = scan.readSource(home, owner, homeStorage, project, file)
			}
			// With CompletePerSource each row describes one file, so a file whose content a
			// provider stores is a finding about that file, and the project's other files are
			// still read.
			if files[index].cloudStored && scan.CompletePerSource {
				files[index] = sourceFile[F]{findings: []Warning{{Code: WarnSourceCloudPlaceholder}}}
			}
			if files[index].cloudStored {
				break
			}
		}
		cloudStored := false
		for _, file := range files {
			cloudStored = cloudStored || file.cloudStored
		}
		if cloudStored {
			// A source file whose content is not on this disk: the project is stored with its
			// provider, and a partial listing from the other file would misdescribe it, because
			// each row's columns can come from several files.
			storedElsewhere[fsscan.ClassCloudPlaceholder]++
			continue
		}
		// One file refused as a symbolic link beside a readable other file: the readable file's
		// rows are published, marked incomplete, with a finding naming the refused file. Without
		// it, go.sum rows beside a refused go.mod would read as versions go.mod does not require.
		// A scanner that reports every refused link needs no sibling.
		for index := range files {
			if !files[index].linkRefused {
				continue
			}
			report := scan.ReportRefusedLink
			for other := range files {
				report = report || (other != index &&
					(files[other].present || len(files[other].findings) > 0))
			}
			if report {
				files[index].findings = append(files[index].findings, Warning{Code: WarnSourceLinkRefused})
			}
		}
		// A related file at the root that is only counted, such as a go.work: counted whether or
		// not the root has the files read, since without them the project would look as if it
		// had nothing to list.
		if !stopped && scan.Observe != nil {
			if !fsscan.BudgetRemains(ctx, deadline) {
				note(Warning{Code: budgetCode(ctx)})
				stopped = true
			} else if scan.Observe(home, homeStorage, project.Rel) {
				observed++
			}
		}
		rows := scan.projectRows(home, project, files, read)
		if partial {
			for index := range rows {
				rows[index].ScanComplete = false
			}
		}
		size := scan.outputBytes(rows, account)
		if used.Rows+scan.listedRows(rows) > remaining.Rows || used.Bytes+size > remaining.Bytes {
			// Keep what fits, report the limit that was reached, and stop. The kept rows of this
			// project are marked incomplete; the rows of projects before it are unchanged.
			room := Limits{Rows: remaining.Rows - used.Rows, Bytes: remaining.Bytes - used.Bytes}
			kept, byRows, byBytes := scan.keepListedRows(rows, room, account)
			out = append(out, kept...)
			if byRows {
				note(Warning{Code: WarnRowLimitInHome, Limit: int64(limits.Rows)})
			}
			if byBytes {
				note(Warning{Code: WarnOutputSizeInHome, Limit: int64(limits.Bytes)})
			}
			halted = true
			break
		}
		used.Rows += scan.listedRows(rows)
		used.Bytes += size
		out = append(out, rows...)
		if stopped {
			halted = true
			break
		}
	}
	if scan.HomeRows != nil && !halted {
		out = append(out, scan.homeRows(ctx, account, homeStorage, deadline, remaining, used,
			limits, pathFilter)...)
	}
	// Counted rather than listed, like projects outside the home: where a project is stored
	// defines what a table reads, so these leave scan_complete alone.
	for _, stored := range []struct {
		class fsscan.ErrClass
		code  Code
	}{
		{fsscan.ClassCloudPlaceholder, WarnProjectInCloudStorage},
		{fsscan.ClassNetworkFilesystem, WarnProjectOnNetworkFS},
		{fsscan.ClassUserspaceFilesystem, WarnProjectOnUserspaceFS},
	} {
		if count := storedElsewhere[stored.class]; count > 0 {
			note(Warning{Code: stored.code, Count: count})
		}
	}
	if observed > 0 {
		note(Warning{Code: scan.ObserveCode, Count: observed})
	}
	classes := make([]fsscan.ErrClass, 0, len(dirUnreadable))
	for class := range dirUnreadable {
		classes = append(classes, class)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })
	for _, class := range classes {
		note(Warning{Code: WarnProjectDirUnreadable, Count: dirUnreadable[class], Class: class})
	}
	return out
}

// homeRows lists the rows HomeRows reads in one home, labeled with it, keeping those a
// project_path constraint names, if any, and what fits in the output caps after the project rows,
// which used is. A cap it reaches is noted, and the rows kept of a directory the cap cut are
// marked incomplete. A stop for the time budget or a cancellation while HomeRows reads is noted.
func (scan Scanner[E, P, F]) homeRows(ctx context.Context, account fsscan.UserHome,
	homeStorage fsscan.ErrClass, deadline time.Time, remaining, used, limits Limits,
	pathFilter map[string]struct{}) []Row[E, P] {
	home := account.Path
	wanted := func(dir string) bool {
		_, named := pathFilter[dir]
		return pathFilter == nil || named
	}
	stopped := false
	scope := HomeScope{Home: home, Owner: account.OwnerID(), Storage: homeStorage, Wanted: wanted,
		Continue: func() bool {
			stopped = stopped || !fsscan.BudgetRemains(ctx, deadline)
			return !stopped
		}}
	// HomeRows checks the budget only before a read it makes, so a stop is reported only when a
	// directory the query asks about was left unread.
	var rows []Row[E, P]
	for _, r := range scan.HomeRows(scope) {
		if !wanted(r.ProjectPath) {
			continue
		}
		r.Home = home
		rows = append(rows, r)
	}
	if stopped {
		rows = append(rows, Row[E, P]{Home: home, Warning: Warning{Code: budgetCode(ctx)}})
	}
	if used.Rows+scan.listedRows(rows) <= remaining.Rows &&
		used.Bytes+scan.outputBytes(rows, account) <= remaining.Bytes {
		return rows
	}
	room := Limits{Rows: remaining.Rows - used.Rows, Bytes: remaining.Bytes - used.Bytes}
	kept, byRows, byBytes := scan.keepListedRows(rows, room, account)
	// keepListedRows marks every row it keeps incomplete. A directory whose listed rows all fit
	// keeps its own completeness: listed[i] is the i-th listed row, and the kept listed rows are
	// the first of them.
	var listed []Row[E, P]
	total := make(map[string]int)
	for _, r := range rows {
		if r.Entry.Listed() {
			listed = append(listed, r)
			total[r.ProjectPath]++
		}
	}
	keptPerPath := make(map[string]int)
	for _, r := range kept {
		if r.Entry.Listed() {
			keptPerPath[r.ProjectPath]++
		}
	}
	index := 0
	for position := range kept {
		if !kept[position].Entry.Listed() {
			continue
		}
		if path := kept[position].ProjectPath; keptPerPath[path] == total[path] {
			kept[position].ScanComplete = listed[index].ScanComplete
		}
		index++
	}
	if byRows {
		kept = append(kept, Row[E, P]{Home: home,
			Warning: Warning{Code: WarnRowLimitInHome, Limit: int64(limits.Rows)}})
	}
	if byBytes {
		kept = append(kept, Row[E, P]{Home: home,
			Warning: Warning{Code: WarnOutputSizeInHome, Limit: int64(limits.Bytes)}})
	}
	return kept
}

// projectRows turns a project's parsed files into rows: the table's listed rows, followed by the
// findings about each file in order, one diagnostic row each. A finding about any file marks
// every listed row for the project incomplete, because each row's columns can come from several
// files. With CompletePerSource, a finding marks only the listed rows whose SourceFile is that
// file, and a listed row with no SourceFile Files names takes the project's completeness. A file
// that is absent is not a finding: a project with no go.sum has rows with empty go.sum columns,
// and they are complete. A row Build marks Incomplete, and a diagnostic row Build returns, is
// incomplete whatever the findings.
func (scan Scanner[E, P, F]) projectRows(home string, project devclients.Project,
	files []sourceFile[F], read int) []Row[E, P] {
	values := make([]F, len(files))
	complete, findings := true, 0
	// sourceComplete maps each file Files names to whether it had no finding.
	sourceComplete := make(map[string]bool, len(files))
	for index, file := range files {
		values[index] = file.value
		// A file a stop left unread is noted too, so Build does not take it for an absent one.
		if scan.Noted != nil && (len(file.findings) > 0 || index >= read) {
			values[index] = scan.Noted(file.value)
		}
		sourceComplete[scan.Files[index]] = len(file.findings) == 0
		if len(file.findings) > 0 {
			complete = false
			findings += len(file.findings)
		}
	}
	listed := scan.Build(project, values)
	rows := make([]Row[E, P], 0, len(listed)+findings)
	for _, r := range listed {
		r.Home, r.ProjectPath, r.ScanComplete = home, project.Abs, complete
		if ownComplete, named := sourceComplete[r.SourceFile]; scan.CompletePerSource && named {
			r.ScanComplete = ownComplete
		}
		r.ScanComplete = r.ScanComplete && !r.Incomplete && r.Entry.Listed()
		rows = append(rows, r)
	}
	for index, file := range files {
		for _, w := range file.findings {
			rows = append(rows, Row[E, P]{Home: home, ProjectPath: project.Abs,
				SourceFile: scan.Files[index], Warning: w})
		}
	}
	return rows
}
