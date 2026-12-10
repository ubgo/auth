package auth

// sweepRunTable is auth_sweep_runs: one row is the last run of one sweep
// (today only the library's own, sweepRunName) for SweepIfDue: when it ran,
// how many rows it deleted, and the count per owner and table. Declared
// whether or not WithSweepSchedule is on (coreTables).
func (a *Auth) sweepRunTable(t SQLTypes) tableDef {
	return tableDef{
		t:   a.realTable(TableSweepRun),
		was: a.FormerTableName(TableSweepRun),
		pk:  []string{colSweepRunName},
		cols: []columnDef{
			column(t, colSweepRunName, ColumnKey, notNull),
			column(t, colSweepRunLastRanAt, ColumnTimestamp, notNull),
			column(t, colSweepRunDeleted, ColumnInt, notNull),
			column(t, colSweepRunCounts, ColumnDoc, notNull),
		},
	}
}
