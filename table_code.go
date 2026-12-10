package auth

// codeTable is auth_codes: one row is one short one-time code sent to a
// subject (an address or a number) for one purpose, stored as its hash, with
// its failed attempts, its expiry and, for a reusable generated code, the
// code itself sealed (CodeOptions.Reuse).
func (a *Auth) codeTable(t SQLTypes) tableDef {
	code := a.realTable(TableCode)
	return tableDef{
		t:   code,
		was: a.FormerTableName(TableCode),
		pk:  []string{colCodeID},
		cols: []columnDef{
			column(t, colCodeID, ColumnID, notNull),
			column(t, colCodeSubject, ColumnText, notNull),
			column(t, colCodePurpose, ColumnKey, notNull),
			column(t, colCodeHash, ColumnHash, notNull),
			column(t, colCodeAttempts, ColumnInt, defaultZero),
			column(t, colCodeExpiresAt, ColumnTimestamp, notNull),
			column(t, colCodeCreatedAt, ColumnTimestamp, notNull),
			column(t, colCodeSealed, ColumnLong, nullable),
		},
		indexes: []indexDef{
			// The live code of one subject and purpose (check, replace).
			a.conventionIndex(TableCode, typeCode, colCodeSubject, colCodePurpose).formerly(a.FormerTableName(TableCode) + indexSuffixSubject),
		},
	}
}
