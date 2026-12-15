# A command-line tool's key that acts as the person

The app's own command-line tool signs in once (for example through the device flow of `plugin/deviceauth`) and keeps an API key of the person. The app wants the tool to do whatever the person's dashboard does with organizations: list them, create one, rename it, invite. By default every `/auth` operation that needs a person refuses a key (`auth.api_key_refused`); `auth.WithAPIKeyAccess` names the plugins a key may run as its user, and the scope the key must carry for it. The person's account security stays out of reach: a key never signs the person out, lists their sessions or keys, or runs a fresh-sign-in operation.

What it puts together:

- `plugin/apikey` with two scopes: `cli` for the tool's keys, `reports:read` for a report script.
- `auth.WithAPIKeyAccess(auth.APIKeyAccess{Plugins: []string{organization.PluginName}, Scope: "cli"})`: a key with `cli` runs every organization operation as its user, with the plugin's own role checks.
- Requests made with a key as the tool sends it: `Authorization: Bearer <key>` (`auth.CredentialBearer`).

## Run it

```sh
cd examples
go run ./cli-keys
```

It uses an in-memory SQLite database, prints each step and exits:

```text
cli key: create acme: ok
cli key: rename acme: ok
cli key: list: ok, 1 organization(s)
cli key: sign out everywhere: auth.api_key_refused
cli key: list keys: auth.api_key_refused
reports key: list: auth.api_key_refused
```

## Tests

`go test ./cli-keys` runs the program and checks every line above. The guide is [apikey › Step 11](../../docs/plugins/apikey.md#step-11--let-a-key-do-the-persons-work-in-chosen-plugins-authwithapikeyaccess).
