package auth

// verificationTable is auth_verifications: one row is one single-use token
// sent to an identifier for one purpose (a verification link, a password
// reset), stored as its hash, with its expiry, when it was spent, and the
// free text the purpose's plugin keeps with it (Verification.Meta).
func (a *Auth) verificationTable(t SQLTypes) tableDef {
	verification := a.realTable(TableVerification)
	return tableDef{
		t:   verification,
		was: a.FormerTableName(TableVerification),
		pk:  []string{ColVerificationID},
		cols: []columnDef{
			column(t, ColVerificationID, ColumnID, notNull),
			column(t, ColVerificationIdentifier, ColumnKey, notNull),
			column(t, ColVerificationPurpose, ColumnKey, notNull),
			column(t, ColVerificationTokenHash, ColumnHash, notNull),
			column(t, ColVerificationExpiresAt, ColumnTimestamp, notNull),
			column(t, ColVerificationConsumedAt, ColumnTimestamp, nullable),
			column(t, ColVerificationMeta, ColumnLong, defaultEmpty),
			column(t, ColVerificationCreatedAt, ColumnTimestamp, notNull),
		},
		uniques: []uniqueDef{
			// A token hash finds exactly one verification.
			{cols: []string{ColVerificationTokenHash}},
		},
		indexes: []indexDef{
			// The tokens of one identifier and purpose (resend, spend the
			// others when one is used).
			a.conventionIndex(TableVerification, typeVerification, ColVerificationIdentifier, ColVerificationPurpose).formerly(a.FormerTableName(TableVerification) + indexSuffixLookup),
		},
	}
}
