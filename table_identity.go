package auth

// identityTable is auth_identities: one row is one identifier a user signs in
// or is reached with (an email address, a phone number, a username), of one
// kind, in its normalized and its typed form, with when it was verified,
// whether it is the user's primary one of its kind, and the tenant scope it
// is unique within. Each identifier kind a plugin registers as unique adds
// its uniqueness rule (identityUnique) after the declared indexes.
func (a *Auth) identityTable(engine string, t SQLTypes) tableDef {
	identity := a.realTable(TableIdentity)
	def := tableDef{
		t:   identity,
		was: a.FormerTableName(TableIdentity),
		pk:  []string{ColIdentityID},
		cols: []columnDef{
			column(t, ColIdentityID, ColumnID, notNull),
			column(t, ColIdentityUserID, ColumnID, notNull),
			column(t, ColIdentityKind, ColumnKey, notNull),
			column(t, ColIdentityValue, ColumnText, notNull),
			column(t, ColIdentityValueRaw, ColumnText, defaultEmpty),
			column(t, ColIdentityVerifiedAt, ColumnTimestamp, nullable),
			column(t, ColIdentityIsPrimary, ColumnBool, defaultFalse),
			column(t, ColIdentityScopeID, ColumnKey, nullable),
			column(t, ColIdentityCreatedAt, ColumnTimestamp, notNull),
		},
		indexes: []indexDef{
			// A user's identifiers (the account page, DeleteUser).
			a.conventionIndex(TableIdentity, typeIdentity, ColIdentityUserID).formerly(a.FormerTableName(TableIdentity) + indexSuffixUser),
			// Sign-in: the identity of one kind and value.
			a.conventionIndex(TableIdentity, typeIdentity, ColIdentityKind, ColIdentityValue).formerly(a.FormerTableName(TableIdentity) + indexSuffixLookup),
		},
	}
	for _, k := range a.uniqueKinds() {
		// One value of kind k belongs to one user (per scope when the kind
		// is ScopedByTenant, among verified rows when UniqueOnlyVerified).
		col, ix := a.identityUnique(engine, t, identity, k)
		if col != nil {
			def.cols = append(def.cols, *col)
		}
		def.indexes = append(def.indexes, ix)
	}
	return def
}
