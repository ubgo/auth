package auth

// userTable is auth_users: one row is one user account, whatever methods it
// signs in with, with its display name and image, the time it was made and
// last changed, and the time before which every session it holds is void.
// The app's own user columns (WithUserColumns) follow the core's, each
// Unique one with its unique index; a plugin's columns on this table are the
// plugin's (pluginExtension), not the core's.
func (a *Auth) userTable(engine string, t SQLTypes) (tableDef, error) {
	user := tableDef{
		t:   a.realTable(TableUser),
		was: a.FormerTableName(TableUser),
		pk:  []string{ColUserID},
		cols: []columnDef{
			column(t, ColUserID, ColumnID, notNull),
			column(t, ColUserName, ColumnShortText, defaultEmpty),
			column(t, ColUserImage, ColumnLong, defaultEmpty),
			column(t, ColUserCreatedAt, ColumnTimestamp, notNull),
			column(t, ColUserUpdatedAt, ColumnTimestamp, notNull),
			column(t, ColUserSessionsValidAfter, ColumnTimestamp, nullable),
		},
	}
	app, err := a.extensionColumns(engine, AppName)
	if err != nil {
		return tableDef{}, err
	}
	user.cols = append(user.cols, app.cols...)
	user.indexes = append(user.indexes, app.indexes...)
	return user, nil
}
