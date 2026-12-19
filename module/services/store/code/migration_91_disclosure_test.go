package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The managed migrator owns the tables but cannot see tenant data through
// FORCE RLS. A plain SELECT guard would silently lose disclosure policy.
func TestMigration91ProtectsReceiptsUnderForcedRLS(t *testing.T) {
	db, url := throwawayPostgres(t)
	ledger := ledgerUpTo(t, 91)
	if err := migrateStoreFrom("file://"+ledger, url); err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile(filepath.Join(ledger, "91_receipt_disclosure.down.sql"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
 CREATE ROLE migration_owner NOSUPERUSER NOBYPASSRLS NOINHERIT;
 ALTER TABLE public.datasource_operation_attempts OWNER TO migration_owner;
 INSERT INTO users(uuid, primary_email, profile) VALUES ('00000000-0000-0000-0000-000000000001','user@example.com','{"name":"Jane Doe"}');
 INSERT INTO organizations(id,name,slug,owner_id) VALUES ('00000000-0000-0000-0000-000000000002','Acme','example-upgrade','00000000-0000-0000-0000-000000000001');
 INSERT INTO datasource_operation_attempts(org_id,effect_id,actor_id,source_id,operation,declaration_digest,request_digest,protect_output)
 VALUES ('00000000-0000-0000-0000-000000000002','one','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000003','counts','digest','body',true);`)
	if err != nil {
		t.Fatal(err)
	}
	rollback := func() error {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := tx.Rollback(); err != nil {
				t.Errorf("roll back migration probe: %v", err)
			}
		}()
		if _, err = tx.Exec("SET LOCAL ROLE migration_owner"); err != nil {
			t.Fatal(err)
		}
		var visible int
		if err = tx.QueryRow("SELECT count(*) FROM public.datasource_operation_attempts").Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("expected no visible markers, got %d, %v", visible, err)
		}
		_, err = tx.Exec(string(down))
		return err
	}
	if err := rollback(); err == nil || !strings.Contains(err.Error(), "protected_source_attempts_remain") {
		t.Fatalf("rollback failed to guard retained evidence: %v", err)
	}
	if _, err = db.Exec("UPDATE public.datasource_operation_attempts SET protect_output=false"); err != nil {
		t.Fatal(err)
	}
	if err := rollback(); err != nil {
		t.Fatal(err)
	}
}
