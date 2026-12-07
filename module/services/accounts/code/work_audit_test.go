package main

import (
	"testing"

	"accounts/pkg/business"

	"github.com/stretchr/testify/require"
)

func TestConfiguredAuditSinkDefaultsToPostgres(t *testing.T) {
	t.Setenv("AUDIT_SINK", "")
	mode, sink, err := configuredAuditSink()
	require.NoError(t, err)
	require.Equal(t, auditSinkPostgres, mode)
	require.Nil(t, sink)

	t.Setenv("AUDIT_SINK", "postgres")
	mode, sink, err = configuredAuditSink()
	require.NoError(t, err)
	require.Equal(t, auditSinkPostgres, mode)
	require.Nil(t, sink)
}

func TestConfiguredAuditSinkBothRequiresExternalURL(t *testing.T) {
	t.Setenv("AUDIT_SINK", "both")
	t.Setenv("AUDIT_EXTERNAL_URL", "")
	_, _, err := configuredAuditSink()
	require.ErrorContains(t, err, "AUDIT_EXTERNAL_URL")

	t.Setenv("AUDIT_EXTERNAL_URL", "https://warehouse.example/audit")
	mode, sink, err := configuredAuditSink()
	require.NoError(t, err)
	require.Equal(t, auditSinkBoth, mode)
	require.IsType(t, &business.HTTPAuditSink{}, sink)
}

func TestConfiguredAuditSinkRejectsExternalOnly(t *testing.T) {
	t.Setenv("AUDIT_SINK", "external")
	_, _, err := configuredAuditSink()
	require.ErrorContains(t, err, "not permitted")
}

func TestConfiguredAuditSinkRejectsUnknownMode(t *testing.T) {
	t.Setenv("AUDIT_SINK", "kafka")
	_, _, err := configuredAuditSink()
	require.ErrorContains(t, err, "must be postgres, warehouse or both")
}

func TestConfiguredAuditSinkSelectsWarehouse(t *testing.T) {
	t.Setenv("AUDIT_SINK", "warehouse")
	mode, sink, err := configuredAuditSink()
	require.NoError(t, err)
	require.Equal(t, auditSinkWarehouse, mode)
	require.Nil(t, sink)
}

func TestWarehouseAuditArchiveMode(t *testing.T) {
	require.ErrorContains(t, validateAuditArchiveMode(auditSinkWarehouse, "audit/archive"), "immutable daily archives")
	require.NoError(t, validateAuditArchiveMode(auditSinkWarehouse, ""))
	require.NoError(t, validateAuditArchiveMode(auditSinkPostgres, "audit/archive"))
	require.NoError(t, validateAuditArchiveMode(auditSinkBoth, "audit/archive"))
}

func TestWarehouseAuditRefusesIncompleteOrSharedBindings(t *testing.T) {
	const config = "CODEFLY__WORKSPACE_CONFIGURATION__AUDIT_WAREHOUSE__"
	const secret = "CODEFLY__WORKSPACE_SECRET_CONFIGURATION__AUDIT_WAREHOUSE__"
	t.Setenv(config+"DATASET", "audit_details")
	t.Setenv(config+"WRITE_ENDPOINT", "127.0.0.1:1234")
	t.Setenv(config+"READ_ENDPOINT", "127.0.0.1:1234")
	t.Setenv(secret+"WRITE_TOKEN", "write-test-token")
	t.Setenv(secret+"READ_TOKEN", "")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__INTERNAL_TRANSPORT__MESH_PROTECTED", "")
	_, _, _, err := connectAuditWarehouse(t.Context(), nil)
	require.ErrorContains(t, err, "read-token")
	t.Setenv(secret+"READ_TOKEN", "read-test-token")
	_, _, _, err = connectAuditWarehouse(t.Context(), nil)
	require.ErrorContains(t, err, "separate warehouse gateways")
}
