# API keys bound to an organization, deleted with it

The app gives each member of an organization an API key bound to that organization through the key's metadata, `{"org":"<organization id>"}`. When the organization is deleted, every key bound to it must stop working at once, including the keys of people who already left, and the keys must go in the same transaction as the organization: if the delete fails halfway, the keys stay with the organization. `apikey.DeleteKeysByMetadata`, called from the organization plugin's `AfterDeleteOrg` hook with the hook's `ctx`, does both. The same works for any record of the app's own that keys are bound to (a workspace, a project, a tenant): call it with that record's member and id inside the transaction that deletes the record (`auth.Tx`).

What it puts together:

- `plugin/apikey` with one scope, `reports:read`, and `plugin/organization` with `Hooks.AfterDeleteOrg` calling `ak.DeleteKeysByMetadata(ctx, map[string]string{"org": o.ID})`.
- `keyFor`: `CreateFor` with the metadata built by `json.Marshal`, so any id is a valid JSON string. `CreateFor` takes metadata without `apikey.AllowMetadata`, because the caller is the app.
- `setup`: alice and bob in acme, carol in widgets, a key each bound to their organization. bob then leaves acme (`RemoveMemberFor`); his key stays bound to it.

## Run it

```sh
cd examples
go run ./org-bound-keys
```

It uses an in-memory SQLite database, prints each step and exits:

```text
before: alice@acme key valid=true
before: bob (left acme) key valid=true
before: carol@widgets key valid=true
deleted organization acme
after: alice@acme key valid=false
after: bob (left acme) key valid=false
after: carol@widgets key valid=true
```

## Tests

`go test ./org-bound-keys` runs the program end to end, then deletes acme inside the app's own `auth.Tx` and fails that transaction after the delete: inside it the keys are already gone, and after the rollback acme and both bound keys are back and verify again.

The guide is [docs/plugins/apikey.md](../../docs/plugins/apikey.md), "Delete the keys bound to a record".
