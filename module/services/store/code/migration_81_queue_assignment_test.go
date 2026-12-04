package main

import (
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
)

func TestMigration81RestrictsQueueSelectionAndRollsBack(t *testing.T) {
	db, databaseURL := throwawayPostgres(t)
	ledger, err := filepath.Abs(ledgerUpTo(t, 81))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateStoreFrom("file://"+ledger, databaseURL); err != nil {
		t.Fatal(err)
	}
	runner, err := migrate.New("file://"+ledger, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = runner.Close() }()
	const fn = "public.module_queue_assignable(text,text,text,text,text)"
	for _, role := range []string{"app_job_worker", "app_tenant"} {
		var allowed bool
		if err := db.QueryRow("SELECT has_function_privilege($1, $2, 'EXECUTE')", role, fn).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed != (role == "app_job_worker") {
			t.Fatalf("role %s queue selection privilege: %t", role, allowed)
		}
	}
	if err := runner.Steps(-1); err != nil {
		t.Fatal(err)
	}
	var removed bool
	if err := db.QueryRow("SELECT to_regprocedure($1) IS NULL", fn).Scan(&removed); err != nil || !removed {
		t.Fatalf("rollback: removed %t, error %v", removed, err)
	}
	if err := runner.Steps(1); err != nil {
		t.Fatal(err)
	}
}
