package go_modules

import (
	"context"
	"time"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// Names for the scan's codes and entry points, so these tests read as the table's own.
const (
	warnRosterUnreachable         = projectscan.WarnRosterUnreachable
	warnRosterQueryFailed         = projectscan.WarnRosterQueryFailed
	warnRosterAccountUnnamed      = projectscan.WarnRosterAccountUnnamed
	warnAccountNotInspected       = projectscan.WarnAccountNotInspected
	warnAccountsHomeUnusable      = projectscan.WarnAccountsHomeUnusable
	warnHomeUnreadable            = projectscan.WarnHomeUnreadable
	warnAccountNotInRoster        = projectscan.WarnAccountNotInRoster
	warnNamedPathNotPublished     = projectscan.WarnNamedPathNotPublished
	warnNamedPathOutsideHomes     = projectscan.WarnNamedPathOutsideHomes
	warnNamedPathNoRows           = projectscan.WarnNamedPathNoRows
	warnBudgetExhaustedPreHome    = projectscan.WarnBudgetExhaustedPreHome
	warnRowLimitPreHome           = projectscan.WarnRowLimitPreHome
	warnRowLimitInHome            = projectscan.WarnRowLimitInHome
	warnOutputSizePreHome         = projectscan.WarnOutputSizePreHome
	warnOutputSizeInHome          = projectscan.WarnOutputSizeInHome
	warnCancelledPreHome          = projectscan.WarnCancelledPreHome
	warnBudgetExhaustedInHome     = projectscan.WarnBudgetExhaustedInHome
	warnCancelledInHome           = projectscan.WarnCancelledInHome
	warnAppDataUndetermined       = projectscan.WarnAppDataUndetermined
	warnAppDataRedirectedOut      = projectscan.WarnAppDataRedirectedOut
	warnProjectListUnreadable     = projectscan.WarnProjectListUnreadable
	warnProjectListTruncated      = projectscan.WarnProjectListTruncated
	warnWorkspaceListUnreadable   = projectscan.WarnWorkspaceListUnreadable
	warnWorkspaceListTruncated    = projectscan.WarnWorkspaceListTruncated
	warnWorkspaceRecordUnreadable = projectscan.WarnWorkspaceRecordUnreadable
	warnWorkspaceRecordMalformed  = projectscan.WarnWorkspaceRecordMalformed
	warnWorkspaceRecordsOlder     = projectscan.WarnWorkspaceRecordsOlder
	warnProjectOutsideHome        = projectscan.WarnProjectOutsideHome
	warnProjectRemoteOrigin       = projectscan.WarnProjectRemoteOrigin
	warnProjectMalformed          = projectscan.WarnProjectMalformed
	warnProjectInCloudStorage     = projectscan.WarnProjectInCloudStorage
	warnProjectOnNetworkFS        = projectscan.WarnProjectOnNetworkFS
	warnProjectOnUserspaceFS      = projectscan.WarnProjectOnUserspaceFS
	warnSourceUserspaceFS         = projectscan.WarnSourceUserspaceFS
	warnProjectRefused            = projectscan.WarnProjectRefused
	warnProjectDirUnreadable      = projectscan.WarnProjectDirUnreadable
	warnSourceUnreadable          = projectscan.WarnSourceUnreadable
	warnSourceLinkRefused         = projectscan.WarnSourceLinkRefused
	warnSourceTooLarge            = projectscan.WarnSourceTooLarge
)

// outputLimits is a number of module rows and a number of bytes, as the caps on one query or as
// what remains of them.
type outputLimits struct {
	rows  int
	bytes int
}

func (limits outputLimits) shared() projectscan.Limits {
	return projectscan.Limits{Rows: limits.rows, Bytes: limits.bytes}
}

func discoverWithin(ctx context.Context, clienter utils.OsqueryClienter,
	userFilter, pathFilter map[string]struct{}, limits outputLimits) []row {
	return scanner.DiscoverWithin(ctx, clienter, userFilter, pathFilter, limits.shared())
}

func rowsForHome(ctx context.Context, home fsscan.UserHome, deadline time.Time,
	remaining, limits outputLimits, pathFilter map[string]struct{},
	scanned map[string][]row) []row {
	return scanner.RowsForHome(ctx, home, deadline, remaining.shared(), limits.shared(), pathFilter,
		scanned)
}

func discoverHome(ctx context.Context, account fsscan.UserHome, deadline time.Time,
	remaining, limits outputLimits, pathFilter map[string]struct{}) []row {
	return scanner.DiscoverHome(ctx, account, deadline, remaining.shared(), limits.shared(), pathFilter)
}

func addAgentLists(ctx context.Context, home, owner string, homeStorage fsscan.ErrClass,
	deadline time.Time, collector *devclients.Collector, note func(warning)) bool {
	return scanner.AddAgentLists(ctx, home, owner, homeStorage, deadline, collector, note)
}

func readFailure(err error) (warning, bool) { return projectscan.ReadFailure(err, maxGoFileSize) }

func moduleRows(rows []row) int {
	count := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			count++
		}
	}
	return count
}

// render is a warning rendered from this table's catalogue.
func render(w warning) string { return w.Render(warnSentences) }

var (
	rowBytes      = scanner.RowBytes
	jsonWidth     = projectscan.JSONWidth
	publishedPath = projectscan.PublishedPath
)
