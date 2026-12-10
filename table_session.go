package auth

// sessionTable is auth_sessions: one row is one signed-in session of a user
// (one browser or device), with its token hash, its lifetimes, and the
// factor, impersonation, task and token-rotation state of that sign-in.
func (a *Auth) sessionTable(t SQLTypes) tableDef {
	session := a.realTable(TableSession)
	return tableDef{
		t:   session,
		was: a.FormerTableName(TableSession),
		pk:  []string{ColSessionID},
		cols: []columnDef{
			column(t, ColSessionID, ColumnID, notNull),
			column(t, ColSessionUserID, ColumnID, notNull),
			column(t, ColSessionTokenHash, ColumnHash, notNull),
			column(t, ColSessionExpiresAt, ColumnTimestamp, notNull),
			column(t, ColSessionLastSeenAt, ColumnTimestamp, notNull),
			column(t, ColSessionIP, ColumnShortText, defaultEmpty),
			column(t, ColSessionUserAgent, ColumnLong, defaultEmpty),
			column(t, ColSessionCreatedAt, ColumnTimestamp, notNull),
			column(t, ColSessionFactorPending, ColumnBool, defaultFalse),
			column(t, ColSessionImpersonator, ColumnID, nullable),
			column(t, ColSessionTransient, ColumnBool, defaultFalse),
			column(t, ColSessionIdleSeconds, ColumnInt, defaultZero),
			column(t, ColSessionRefreshSeconds, ColumnInt, defaultZero),
			column(t, ColSessionMaxExpiresAt, ColumnTimestamp, nullable),
			column(t, ColSessionRevokedAt, ColumnTimestamp, nullable),
			column(t, ColSessionData, ColumnDoc, nullable),
			column(t, ColSessionReauthenticatedAt, ColumnTimestamp, nullable),
			column(t, ColSessionTasks, ColumnShortText, defaultEmpty),
			column(t, ColSessionPreviousTokenHash, ColumnHash, nullable),
			column(t, ColSessionPreviousValidUntil, ColumnTimestamp, nullable),
		},
		uniques: []uniqueDef{
			// A token hash finds exactly one session.
			{cols: []string{ColSessionTokenHash}},
		},
		indexes: []indexDef{
			// A user's sessions (list, revoke all).
			a.conventionIndex(TableSession, typeSession, ColSessionUserID).formerly(a.FormerTableName(TableSession) + indexSuffixUser),
			// The previous token during its grace period after a rotation.
			a.conventionIndex(TableSession, typeSession, ColSessionPreviousTokenHash).formerly(a.FormerTableName(TableSession) + indexSuffixPreviousToken),
		},
	}
}
