package apikey

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/ubgo/sqlb"
)

// ErrEmptyMetadataMatch is DeleteKeysByMetadata called with no member to
// match. It is refused rather than read as "every key", because a match
// built from an empty value would otherwise delete keys nobody named.
var ErrEmptyMetadataMatch = errors.New("apikey: DeleteKeysByMetadata needs at least one metadata member to match")

// keyMetadataText is the metadata column as text, for the LIKE that narrows
// DeleteKeysByMetadata's read; KeyMetadata is the nullable binding.
var keyMetadataText = sqlb.Col[string](TableKey, ColMetadata)

// deleteChunk bounds the ids in one DELETE ... IN (...), well under every
// engine's limit on bound parameters.
const deleteChunk = 500

// DeleteKeysByMetadata deletes every key whose metadata matches and drops
// their cache entries, so each one stops resolving at once, as Revoke does.
// It is for an app that binds keys to one of its own records through
// Metadata (CreateFor with Metadata: {"workspace":"ws_1"}) and must delete
// them all when that record goes, whoever created them and whether or not
// they are still a member. It returns how many keys went.
//
// Matching: a key matches when, for every name in match, its metadata
// object has a top-level member of exactly that name whose value is a JSON
// string equal to match's value, byte for byte after JSON decoding (no
// trimming, no case folding). Other members of the key's metadata are
// ignored. A member that is missing, nested deeper, or not a string (a
// number, true, null, an object) never matches. Keys of every owner and
// configuration are considered, user-owned and organization-owned alike;
// keys without metadata never match. An empty or nil match is refused with
// ErrEmptyMetadataMatch.
//
// How: the column is plain text on every engine (not jsonb), so the read is
// narrowed in SQL by a LIKE on each name as the library itself writes it
// (metadata is stored as Go's compact encoding of the object, see
// AllowMetadata), and the decision is made in Go on the decoded object, the
// same on SQLite, Postgres and MySQL.
//
// Transaction: the read, the cache drops and the delete run in one
// transaction. Called with a ctx that carries one (an auth.Auth.Tx callback,
// or any hook the library runs inside its operation's transaction, such as
// plugin/organization's Hooks.AfterDeleteOrg) it joins that transaction, so
// the keys go or stay with the caller's own delete; otherwise it opens its
// own. A cache entry that cannot be dropped fails the call and deletes
// nothing, because the key would keep working from the cache.
//
//ds:def id=plugin-deletekeysbymetadata-r7mq2xwd owner=@khanakia stability=stable
func (p *Plugin) DeleteKeysByMetadata(ctx context.Context, match map[string]string) (int64, error) {
	if len(match) == 0 {
		return 0, ErrEmptyMetadataMatch
	}
	var deleted int64
	err := p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		ids, hashes, err := p.keysByMetadata(ctx, match)
		if err != nil {
			return err
		}
		for _, h := range hashes {
			if err := p.cacheDrop(ctx, h); err != nil {
				return err
			}
		}
		for chunk := range slices.Chunk(ids, deleteChunk) {
			n, err := p.core.Exec(ctx, sqlb.NewDelete(p.core.Dialect()).From(TableKey).Where(sqlb.In(KeyID, chunk...)))
			if err != nil {
				return err
			}
			deleted += n
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// keysByMetadata returns the ids and hashes of the keys whose metadata
// matches (see DeleteKeysByMetadata for the rules).
func (p *Plugin) keysByMetadata(ctx context.Context, match map[string]string) (ids []string, hashes [][]byte, err error) {
	where := []sqlb.Predicate{sqlb.IsNotNull(KeyMetadata)}
	for _, name := range slices.Sorted(maps.Keys(match)) {
		// Stored metadata is json.Marshal of a map, which writes each name
		// exactly as json.Marshal writes the string, so this is a superset.
		enc, err := json.Marshal(name)
		if err != nil {
			return nil, nil, err
		}
		where = append(where, sqlb.Contains(keyMetadataText, string(enc)+":"))
	}
	var id string
	var hash []byte
	var meta *string
	err = p.core.Each(ctx, p.core.Select().Columns(sqlb.Bind(KeyID, &id), sqlb.Bind(KeyHash, &hash), sqlb.Bind(KeyMetadata, &meta)).
		From(TableKey).Where(where...), func() error {
		if meta != nil && metadataMatches(*meta, match) {
			ids = append(ids, id)
			hashes = append(hashes, slices.Clone(hash))
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return ids, hashes, nil
}

// metadataMatches reports whether the stored metadata text is an object
// whose top-level members named in match are all JSON strings equal to
// match's values.
func metadataMatches(stored string, match map[string]string) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stored), &obj); err != nil || obj == nil {
		return false
	}
	for name, want := range match {
		raw, ok := obj[name]
		if !ok {
			return false
		}
		raw = bytes.TrimSpace(raw)
		// Only a string: json.Unmarshal of null into a string is a no-op
		// that would leave "" and match an empty value.
		if len(raw) == 0 || raw[0] != '"' {
			return false
		}
		var got string
		if err := json.Unmarshal(raw, &got); err != nil || got != want {
			return false
		}
	}
	return true
}
