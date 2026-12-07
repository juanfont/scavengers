# Database and schema

scav-server uses SQLite in WAL mode with [squibble](https://github.com/tailscale/squibble)
for the schema. The whole schema is in [`sql/schema.sql`](sql/schema.sql), which is
embedded in the binary and applied on startup.

## How it works

`database.New` hands `schema.sql` to squibble as the current schema, with the update
rules in `schemaUpdates` in [`db.go`](db.go). squibble keeps a `_schema_history` table
with the digest of the schema it last applied, and on every start compares it with
the live database.

- An empty database gets everything in `schema.sql`.
- A database that matches needs nothing.
- A database at the `Source` of an update rule runs the rules in order until it
  matches.
- Anything else refuses to start, with an error like
  `failed to apply schema: no update found for digest <SOURCE> (did you add an update rule?)`.

A table a library creates at runtime must be declared in `schema.sql` too, or it reads
as drift the moment a second process opens the database. The `sessions` table is
declared there for that reason.

## Changing the schema

Deployed databases hold data, so every change needs an update rule. Three exist, for
the machine team, for admin holds and for the scav version a machine should run.

1. Copy `sql/schema.sql` as it is now to `testdata/schema_before_<change>.sql`. That
   snapshot is the previous schema, the `Source` of the new rule.
2. Edit `sql/schema.sql`. Keep statements idempotent, with `IF NOT EXISTS`.
3. Append a rule to `schemaUpdates`. Its `Source` is the last rule's `Target`. Its
   `Target` is the digest of the new schema, and `Apply` makes the change, usually with
   `squibble.Exec`:

   ```go
   {
   	// Machines get a team. Existing ones have none.
   	Source: "78a8...",
   	Target: "9bba...",
   	Apply:  squibble.Exec(`ALTER TABLE machines ADD COLUMN team TEXT NOT NULL DEFAULT ''`),
   },
   ```

   To learn the new digest, run the test from step 4 with a placeholder `Target`.
   squibble fails with `missing upgrade from <placeholder> to target <TARGET>`.
4. Add a test to [`migrate_test.go`](migrate_test.go) that opens a database with the
   snapshot through `Open(path, snapshot)`, inserts a row, closes it, opens it again
   with `New` and checks the row after the change. `TestMigrateAdminHold` is an
   example.

Rules stay in the list for good, so a database that missed a release runs them in
order. squibble checks that each rule's result hashes to its `Target`.

See the [squibble docs](https://pkg.go.dev/github.com/tailscale/squibble) for the API.
