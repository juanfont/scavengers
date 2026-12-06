# Server

Notice: the packages `admin`, `auth`, `clientip`, `database` (`sqlite.go`, `sqlite_test.go`, `sqliteconfig`), `frontend`, `middleware`, `tasks` (`queue.go`) and `types` (all files but `config.go`) come from github.com/juanfont/juango v0.5.0, MIT, copied in. The licence is in `LICENSE.juango`.

Changes from juango: `database` imports github.com/glebarez/go-sqlite, the driver Headscale uses, instead of modernc.org/sqlite, because both register the name "sqlite" and the binary panicked at init. `database.New` and `NewWithConfig` are `Open` and `OpenWithConfig`, since the server's own `New(path)` lives in the same package. The `middleware` metrics are prefixed `portal_`, because Headscale's router registers `http_requests_total` with other labels. juango's `config` package is not copied: `types/config.go` already loads the server's configuration.
