package apikey

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/ubgo/auth"
)

// MaxFieldLength is the most characters a key's stored scopes (the
// space-separated list) and stored permissions (their JSON) may each take,
// on every engine. It is the size of their columns on MySQL, VARCHAR(4096),
// where a MySQL VARCHAR counts characters, not bytes; Postgres and SQLite
// would store more, so the plugin checks it before every write and the
// same key works, or is refused the same way, whatever the database.
// Metadata has its own limit of 4096 bytes (ErrBadMetadata).
//
//ds:def id=apikey-maxfieldlength-7kq2vw9d owner=@khanakia stability=stable
const MaxFieldLength = 4096

// ErrFieldTooLong is a key's scopes or permissions taking more than
// MaxFieldLength characters as stored, on create (CreateRequest), on
// update (UpdateRequest.Scopes) and in SetPermissions. The answer's message
// names the field and its length (errors.Is matches this value). Nothing is
// written.
//
//ds:def id=apikey-errfieldtoolong-4mz8rt2c owner=@khanakia stability=stable
var ErrFieldTooLong = auth.NewError("apikey.field_too_long", http.StatusBadRequest, "A field of the key is too long.")

// checkFieldLength is nil when the stored text of field fits
// MaxFieldLength characters, ErrFieldTooLong naming it otherwise.
func checkFieldLength(field, stored string) error {
	if n := utf8.RuneCountInString(stored); n > MaxFieldLength {
		return &auth.Error{Code: ErrFieldTooLong.Code, Status: ErrFieldTooLong.Status,
			Message: fmt.Sprintf("The key's %s take %d characters; a key holds at most %d.", field, n, MaxFieldLength)}
	}
	return nil
}

// scopeColumn is the stored form of scopes (sorted, once, space-separated),
// or ErrFieldTooLong when it passes MaxFieldLength.
func scopeColumn(scopes []string) (string, error) {
	col := strings.Join(normalizeScopes(scopes), scopeSeparator)
	if err := checkFieldLength("scopes", col); err != nil {
		return "", err
	}
	return col, nil
}
