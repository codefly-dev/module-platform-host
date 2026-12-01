package main

import (
	"accounts/pkg/keyservice"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"accounts/pkg/business"
	"accounts/pkg/business/executiontest"
	"accounts/pkg/business/installationtest"
	"accounts/pkg/business/moduleregistrytest"
	"accounts/pkg/infra"

	"github.com/stretchr/testify/require"
)

func clearAuthProviderEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"IDENTITY_PROVIDER",
		"CODEFLY__FIXTURE",
		"CODEFLY__ENVIRONMENT",
		"IDENTITY_CLIENT_ID",
		"IDENTITY_CLIENT_SECRET",
		"IDENTITY_GENERIC_OIDC",
		"CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__IDENTITY_GENERIC_OIDC",
		"IDENTITY_ALLOWED_REDIRECT_URIS",
		"CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__IDENTITY_PROVIDER",
		"CODEFLY__WORKSPACE_SECRET_CONFIGURATION__IDENTITY__IDENTITY_PROVIDER",
		"CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__IDENTITY_CLIENT_ID",
		"CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__IDENTITY_CLIENT_SECRET",
		"CODEFLY__WORKSPACE_SECRET_CONFIGURATION__IDENTITY__IDENTITY_CLIENT_ID",
		"CODEFLY__WORKSPACE_SECRET_CONFIGURATION__IDENTITY__IDENTITY_CLIENT_SECRET",
		"CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__IDENTITY_ALLOWED_REDIRECT_URIS",
		"CODEFLY__WORKSPACE_SECRET_CONFIGURATION__IDENTITY__IDENTITY_ALLOWED_REDIRECT_URIS",
	} {
		t.Setenv(key, "")
	}
}

// clearVaultBinding blanks every carrier of every key the Vault binding reads,
// so a signing-key test observes the binding the case constructs rather than one
// the runtime supplied. Both forms matter: workspaceEnv and the connection's own
// readers prefer the group over the plain process variable, and under `codefly
// ci run` the group is populated from this module's own local defaults —
// including the placeholder AppRole credential in vault.secret.env. Proven by
// running this package with every carrier set to garbage.
// vaultSigningBinding is the key-service binding these cases exercise: the
// signing key on Vault, which is the only backend that can hold it.
func vaultSigningBinding() *keyservice.Binding {
	return &keyservice.Binding{
		Backend:        keyservice.BackendVault,
		SigningBackend: keyservice.BackendVault,
	}
}

func clearVaultBinding(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"VAULT_ADDR", "VAULT_AUTH_METHOD", "VAULT_APPROLE_MOUNT",
		"VAULT_APPROLE_ROLE_ID", "VAULT_APPROLE_SECRET_ID", "VAULT_KEY_CUSTODY",
	} {
		t.Setenv(key, "")
		t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__VAULT__"+key, "")
		t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__VAULT__"+key, "")
	}
	for _, key := range []string{
		"KEY_SERVICE_BACKEND", "KEY_SERVICE_PREVIOUS_BACKEND", "KEY_SERVICE_SIGNING_BACKEND",
		"KEY_SERVICE_KMS_ENVELOPE_KEY", "KEY_SERVICE_KMS_MAC_KEY",
		"KEY_SERVICE_KMS_SIGNING_WRAP_KEY", "KEY_SERVICE_SIGNING_KEY_WRAPPED",
	} {
		t.Setenv(key, "")
		t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__KEY_SERVICE__"+key, "")
	}
	t.Setenv("MESH_PROTECTED", "")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__INTERNAL_TRANSPORT__MESH_PROTECTED", "")
	t.Setenv("CODEFLY__SERVICE_CONFIGURATION__SAAS_STARTER__VAULT___VAULT__ADDRESS", "")
	t.Setenv("CODEFLY__SERVICE_SECRET_CONFIGURATION__SAAS_STARTER__VAULT___VAULT__TOKEN", "")
}

func setIdentityConfiguration(t *testing.T, key, value string) {
	t.Helper()
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__IDENTITY__"+key, value)
}

func TestWorkspaceEnvPreservesExactCodeflyConfigurationName(t *testing.T) {
	const key = "CODEFLY_INTERNAL_TOKEN"
	t.Setenv(key, "")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__INTERNAL_AUTH__"+key, "legacy-normalized")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__INTERNAL-AUTH__"+key, "runtime-exact")
	require.Equal(t, "runtime-exact", workspaceEnv("internal-auth", key))

	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__INTERNAL-AUTH__"+key, "")
	require.Equal(t, "legacy-normalized", workspaceEnv("internal-auth", key))
}

func TestConfiguredMFAStepUpMaxAge(t *testing.T) {
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__MFA_STEP_UP_MAX_AGE", "")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__SECURITY__MFA_STEP_UP_MAX_AGE", "")
	t.Setenv("MFA_STEP_UP_MAX_AGE", "")
	got, err := configuredMFAStepUpMaxAge()
	require.NoError(t, err)
	require.Equal(t, 15*time.Minute, got)

	t.Setenv("MFA_STEP_UP_MAX_AGE", "20m")
	got, err = configuredMFAStepUpMaxAge()
	require.NoError(t, err)
	require.Equal(t, 20*time.Minute, got)

	for _, invalid := range []string{"0", "-1m", "25h", "not-a-duration"} {
		t.Setenv("MFA_STEP_UP_MAX_AGE", invalid)
		_, err = configuredMFAStepUpMaxAge()
		require.Error(t, err, invalid)
	}

	t.Setenv("MFA_STEP_UP_MAX_AGE", "")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__MFA_STEP_UP_MAX_AGE", "25m")
	got, err = configuredMFAStepUpMaxAge()
	require.NoError(t, err)
	require.Equal(t, 25*time.Minute, got)
}

func TestConfiguredSessionPolicy(t *testing.T) {
	for _, key := range []string{
		"SESSION_ABSOLUTE_LIFETIME",
		"SESSION_IDLE_TIMEOUT",
		"SESSION_MAX_ACTIVE_DEVICES",
	} {
		t.Setenv(key, "")
		t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__"+key, "")
		t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__SECURITY__"+key, "")
	}

	policy, err := configuredSessionPolicy()
	require.NoError(t, err)
	require.Equal(t, 7*24*time.Hour, policy.AbsoluteLifetime)
	require.Equal(t, 24*time.Hour, policy.IdleTimeout)
	require.Equal(t, 10, policy.MaxActiveDevices)

	t.Setenv("SESSION_ABSOLUTE_LIFETIME", "720h")
	t.Setenv("SESSION_IDLE_TIMEOUT", "12h")
	t.Setenv("SESSION_MAX_ACTIVE_DEVICES", "4")
	policy, err = configuredSessionPolicy()
	require.NoError(t, err)
	require.Equal(t, 720*time.Hour, policy.AbsoluteLifetime)
	require.Equal(t, 12*time.Hour, policy.IdleTimeout)
	require.Equal(t, 4, policy.MaxActiveDevices)

	for name, value := range map[string]string{
		"SESSION_ABSOLUTE_LIFETIME":  "30m",
		"SESSION_IDLE_TIMEOUT":       "1m",
		"SESSION_MAX_ACTIVE_DEVICES": "101",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SESSION_ABSOLUTE_LIFETIME", "168h")
			t.Setenv("SESSION_IDLE_TIMEOUT", "24h")
			t.Setenv("SESSION_MAX_ACTIVE_DEVICES", "10")
			t.Setenv(name, value)
			_, err := configuredSessionPolicy()
			require.Error(t, err)
		})
	}

	t.Setenv("SESSION_ABSOLUTE_LIFETIME", "12h")
	t.Setenv("SESSION_IDLE_TIMEOUT", "24h")
	t.Setenv("SESSION_MAX_ACTIVE_DEVICES", "10")
	_, err = configuredSessionPolicy()
	require.Error(t, err, "idle timeout cannot exceed absolute lifetime")
}

func TestConfiguredBillingBaseURLRequiresExactSafeOrigin(t *testing.T) {
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__APPLICATION__APP_BASE_URL", "")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__APPLICATION__APP_BASE_URL", "")
	t.Setenv("APP_BASE_URL", "")
	for _, tc := range []struct {
		name        string
		baseURL     string
		environment string
		want        string
		wantError   bool
	}{
		{name: "production https", baseURL: "https://app.example.com", want: "https://app.example.com"},
		{name: "trailing slash normalized", baseURL: "https://app.example.com/", want: "https://app.example.com"},
		{name: "local http", baseURL: "http://localhost:21931", want: "http://localhost:21931"},
		{name: "codefly local uses trusted request origin", environment: "local", want: ""},
		{name: "missing uses trusted request origin", want: ""},
		{name: "remote http rejected", baseURL: "http://app.example.com", wantError: true},
		{name: "path rejected", baseURL: "https://app.example.com/base", wantError: true},
		{name: "query rejected", baseURL: "https://app.example.com?tenant=x", wantError: true},
		{name: "credentials rejected", baseURL: "https://user@app.example.com", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__APPLICATION__APP_BASE_URL", tc.baseURL)
			t.Setenv("CODEFLY__ENVIRONMENT", tc.environment)
			got, err := configuredBillingBaseURL()
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestConfiguredApplicationBaseURLPrefersCodeflyConfiguration(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://raw-env.example.com")
	t.Setenv(
		"CODEFLY__WORKSPACE_CONFIGURATION__APPLICATION__APP_BASE_URL",
		"http://localhost:54321",
	)

	got, err := configuredApplicationBaseURL()
	require.NoError(t, err)
	require.Equal(t, "http://localhost:54321", got)
}

func TestConfiguredApplicationBaseURLDoesNotTrustAmbientShell(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://ambient-shell.example.com")
	t.Setenv("CODEFLY__ENVIRONMENT", "production")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__APPLICATION__APP_BASE_URL", "")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__APPLICATION__APP_BASE_URL", "")

	got, err := configuredApplicationBaseURL()
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestConfiguredWebAuthnRequiresExactRelyingPartyPolicy(t *testing.T) {
	for _, key := range []string{"WEBAUTHN_RP_ID", "WEBAUTHN_RP_DISPLAY_NAME", "WEBAUTHN_RP_ORIGINS"} {
		t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__"+key, "")
		t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__SECURITY__"+key, "")
	}
	t.Setenv("WEBAUTHN_RP_ID", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")
	_, _, _, err := configuredWebAuthn()
	require.Error(t, err)

	t.Setenv("WEBAUTHN_RP_ID", "app.example.com")
	t.Setenv("WEBAUTHN_RP_DISPLAY_NAME", "Acme")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "https://app.example.com, http://localhost:21931/")
	rpID, displayName, origins, err := configuredWebAuthn()
	require.NoError(t, err)
	require.Equal(t, "app.example.com", rpID)
	require.Equal(t, "Acme", displayName)
	require.Equal(t, []string{"https://app.example.com", "http://localhost:21931"}, origins)

	for _, invalidRPID := range []string{"https://app.example.com", "app.example.com:443", "app.example.com/path"} {
		t.Setenv("WEBAUTHN_RP_ID", invalidRPID)
		_, _, _, err = configuredWebAuthn()
		require.Error(t, err, invalidRPID)
	}

	t.Setenv("WEBAUTHN_RP_ID", "app.example.com")
	for _, invalidOrigin := range []string{"app.example.com", "https://app.example.com/path", "ftp://app.example.com"} {
		t.Setenv("WEBAUTHN_RP_ORIGINS", invalidOrigin)
		_, _, _, err = configuredWebAuthn()
		require.Error(t, err, invalidOrigin)
	}
}

func TestConfiguredWebAuthnReadsCodeflySecurityConfiguration(t *testing.T) {
	for _, key := range []string{"WEBAUTHN_RP_ID", "WEBAUTHN_RP_DISPLAY_NAME", "WEBAUTHN_RP_ORIGINS"} {
		t.Setenv(key, "")
	}
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__WEBAUTHN_RP_ID", "localhost")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__WEBAUTHN_RP_DISPLAY_NAME", "Fixture Stack")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__SECURITY__WEBAUTHN_RP_ORIGINS", "http://localhost:21931")

	rpID, displayName, origins, err := configuredWebAuthn()
	require.NoError(t, err)
	require.Equal(t, "localhost", rpID)
	require.Equal(t, "Fixture Stack", displayName)
	require.Equal(t, []string{"http://localhost:21931"}, origins)
}

func TestBuildOAuthRequestPolicySupportsCodeflyOriginAndExactFallbackRedirects(t *testing.T) {
	clearAuthProviderEnvironment(t)

	policy, err := buildOAuthRequestPolicy("workos")
	require.NoError(t, err)
	require.NoError(t, policy.ValidateForPublicOrigin(
		"workos",
		"http://localhost:54321/auth/callback",
		"http://localhost:54321",
	))
	require.Error(t, policy.Validate("workos", "http://localhost:54321/auth/callback"))

	setIdentityConfiguration(t, "IDENTITY_ALLOWED_REDIRECT_URIS", "REPLACE_ME")
	policy, err = buildOAuthRequestPolicy("workos")
	require.NoError(t, err)
	require.Error(t, policy.Validate("workos", "REPLACE_ME"))

	setIdentityConfiguration(t, "IDENTITY_ALLOWED_REDIRECT_URIS", "http://localhost:21931/auth/callback, https://app.acme.com/auth/callback")
	policy, err = buildOAuthRequestPolicy("workos")
	require.NoError(t, err)
	require.NoError(t, policy.Validate("workos", "https://app.acme.com/auth/callback"))
	require.Error(t, policy.Validate("workos", "https://app.acme.com/auth/callback/"))
}

func TestConfiguredAuthProviderDoesNotImplicitlyEnableDevelopment(t *testing.T) {
	clearAuthProviderEnvironment(t)
	require.Empty(t, configuredAuthProvider(""))

	_, _, err := buildProviderStack(configuredAuthProvider(""), "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "IDENTITY_PROVIDER is required")
}

func TestConfiguredAuthProviderAllowsExplicitFixtureMode(t *testing.T) {
	clearAuthProviderEnvironment(t)
	setIdentityConfiguration(t, "IDENTITY_PROVIDER", "fixture")
	require.Equal(t, "dev", configuredAuthProvider("dev-admin"))

	validator, exchanger, err := buildProviderStack(configuredAuthProvider("dev-admin"), "dev-admin")
	require.NoError(t, err)
	require.NotNil(t, validator)
	require.Nil(t, exchanger)
}

func TestConfiguredAuthProviderNormalizesExplicitProvider(t *testing.T) {
	clearAuthProviderEnvironment(t)
	setIdentityConfiguration(t, "IDENTITY_PROVIDER", "  GoOgLe  ")
	require.Equal(t, "google", configuredAuthProvider(""))
}

func TestConfiguredAuthProviderKeepsExternalIdentityWhenDataFixtureIsSelected(t *testing.T) {
	clearAuthProviderEnvironment(t)
	setIdentityConfiguration(t, "IDENTITY_PROVIDER", "workos")
	require.Equal(t, "workos", configuredAuthProvider("dev-admin"), "data fixtures must not replace the Codefly-configured identity provider")
}

func TestFixtureAuthenticationRequiresSDKSelectedFixture(t *testing.T) {
	clearAuthProviderEnvironment(t)
	setIdentityConfiguration(t, "IDENTITY_PROVIDER", "fixture")
	require.Equal(t, "fixture", configuredAuthProvider(""))
	_, _, err := buildProviderStack(configuredAuthProvider(""), "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "explicit Codefly fixture")
}

func TestFixtureVariableCannotOverrideProductionProvider(t *testing.T) {
	clearAuthProviderEnvironment(t)
	setIdentityConfiguration(t, "IDENTITY_PROVIDER", "workos")
	require.Equal(t, "workos", configuredAuthProvider(""))
}

func TestBuildProviderStackRejectsUnknownAndIncompleteProviders(t *testing.T) {
	clearAuthProviderEnvironment(t)

	// An undeclared non-preset value (e.g. a typo of a preset) fails startup
	// closed rather than silently becoming a generic OIDC provider.
	_, _, err := buildProviderStack("unknown", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported identity provider")

	_, _, err = buildProviderStack("workos", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "IDENTITY_CLIENT_ID")

	setIdentityConfiguration(t, "IDENTITY_CLIENT_ID", "REPLACE_ME")
	t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__IDENTITY__IDENTITY_CLIENT_SECRET", "REPLACE_ME")
	_, _, err = buildProviderStack("workos", "")
	require.Error(t, err, "checked-in placeholder credentials must fail startup")
}

func TestDevFixtureAuthProvider(t *testing.T) {
	require.True(t, devFixtureAuthProvider("fixture"))
	require.True(t, devFixtureAuthProvider("dev"))
	require.False(t, devFixtureAuthProvider("workos"))
	require.False(t, devFixtureAuthProvider(""))
}

// With no Vault configured, a real identity provider must fail closed at boot
// rather than sign with an ephemeral key that differs per replica and breaks
// existing sessions. Dev/fixture mode may still generate a key offline.
//
// The refusal must also name the custody verb and the KV path: the incident this
// guards against ended with an operator generating a fresh keypair by hand
// because nothing on the failure path said where the key was supposed to come
// from, which invalidated every live session.
func TestLoadSigningKeyFailsClosedOutsideDevFixture(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)

	_, err := loadSigningKey(context.Background(), vaultSigningBinding(), false, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "Vault")
	require.Contains(t, err.Error(), "secret/data/jwt-signing-key")
	require.Contains(t, err.Error(), "durable identity seed")
	require.Contains(t, err.Error(), "KEY_ROTATION.md")

	priv, err := loadSigningKey(context.Background(), vaultSigningBinding(), true, true)
	require.NoError(t, err)
	require.NotEmpty(t, priv)
}

// keyCustody sets the custody command on both carriers, because workspaceEnv
// prefers the group over the plain process variable: setting only the latter
// leaves the test reading whatever the group carries, and under `codefly ci
// run` the group is populated from this module's own local defaults. Proven by
// running this package with every carrier set to garbage.
func keyCustody(t *testing.T, value string) {
	t.Helper()
	t.Setenv("VAULT_KEY_CUSTODY", value)
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__VAULT__VAULT_KEY_CUSTODY", value)
}

// A diagnostic that is present only when somebody remembered to configure it is
// absent exactly when the incident happens, so a hosted profile refuses to boot
// without it — at a moment the deployment can still be fixed, rather than during
// a crash loop.
func TestKeyCustodyIsRequiredOutsideLocal(t *testing.T) {
	clearVaultBinding(t)
	keyCustody(t, "")
	err := requireKeyCustody(keyservice.BackendVault, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "VAULT_KEY_CUSTODY is required outside the local environment")
	require.Contains(t, err.Error(), "secret/data/jwt-signing-key")

	require.NoError(t, requireKeyCustody(keyservice.BackendVault, true), "a local run has no cell and no seeding command")

	keyCustody(t, "platform-cli seed-identity example-cell")
	require.NoError(t, requireKeyCustody(keyservice.BackendVault, false))
}

// A WITHDRAWN GROUP IS NOT A MISSING VALUE. The module agent declares the
// `vault` group while a Vault is selected and withdraws it with the selection,
// so when the selection and the composition disagree every key in the group
// reads empty at once. The refusal has to name the group and the selection that
// requires it: before this check the first key read answered for the whole
// group, and VAULT_KEY_CUSTODY's refusal sent the operator to put a seeding
// command into a group that was not there.
//
// The mirror case is the point of the whole change: on the cloud key service
// the same emptiness is correct — vault group not declared, key service backend
// is kms — and nothing must refuse.
func TestAWithdrawnVaultGroupIsRefusedByItsOwnReason(t *testing.T) {
	clearVaultBinding(t)

	vault := keyservice.Selected{Backend: keyservice.BackendVault, SigningBackend: keyservice.BackendVault}
	err := requireVaultGroup(vault, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "`vault` configuration group carries no values")
	require.Contains(t, err.Error(), "KEY_SERVICE_BACKEND")
	require.Contains(t, err.Error(), "module.codefly.yaml")
	require.NotContains(t, err.Error(), "VAULT_KEY_CUSTODY is required",
		"the group's absence was reported as one missing key")

	require.NoError(t, requireVaultGroup(vault, true), "a local run reaches the composed vault over loopback")

	// Either family selecting Vault needs the binding: the envelope key is
	// sealed through Transit, the signing key read from KV.
	require.Error(t, requireVaultGroup(keyservice.Selected{
		Backend: keyservice.BackendKMS, SigningBackend: keyservice.BackendVault}, false))
	require.Error(t, requireVaultGroup(keyservice.Selected{
		Backend: keyservice.BackendVault, SigningBackend: keyservice.BackendKMSWrapped}, false))

	// The cloud key service everywhere: no Vault is reached, so the group's
	// absence is the selection working rather than a deployment to refuse.
	require.NoError(t, requireVaultGroup(keyservice.Selected{
		Backend: keyservice.BackendKMS, SigningBackend: keyservice.BackendKMSWrapped}, false))

	// A delivered group clears it on the shipped default alone, which is what a
	// local composition carries and what every deployed one overrides.
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__VAULT__VAULT_AUTH_METHOD", "approle")
	require.NoError(t, requireVaultGroup(vault, false))
}

// And through the real boot path, not the helper alone: a refusal nobody calls
// is decorative. requireStartupConfiguration is what main runs, and the group's
// absence has to answer there BEFORE the custody requirement, which is the
// wrong subject for it.
func TestStartupRefusesAHostedBootWithAWithdrawnVaultGroup(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)
	keyServiceBackend(t, "vault")
	keyCustody(t, "platform-cli seed-identity example-cell")

	err := requireStartupConfiguration(t.Context(), false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "`vault` configuration group carries no values")

	// The positive control: the same boot with the group delivered gets past
	// this check, so the assertion above is about the group and not about a
	// hosted startup refusing for any reason at all.
	vaultGroupDelivered(t)
	if err := requireStartupConfiguration(t.Context(), false); err != nil {
		require.NotContains(t, err.Error(), "`vault` configuration group carries no values")
	}
}

// The cell's own seeding command reaches the operator through the `vault`
// group, because this module names nothing above it. The value is operator free
// text that lands in a log line, so it is collapsed to one line and bounded —
// otherwise whoever writes the group could forge entries around the refusal.
func TestSigningKeyRefusalQuotesTheCellsCustodyCommand(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)
	keyCustody(t, "  platform-cli seed-identity\n  FORGED log line\t<coordinate>  ")

	_, err := loadSigningKey(context.Background(), vaultSigningBinding(), false, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), "platform-cli seed-identity FORGED log line <coordinate>")
	require.NotContains(t, err.Error(), "\n")

	keyCustody(t, strings.Repeat("x", 500))
	_, err = loadSigningKey(context.Background(), vaultSigningBinding(), false, true)
	require.Error(t, err)
	require.Contains(t, err.Error(), strings.Repeat("x", 200)+"…")
	require.NotContains(t, err.Error(), strings.Repeat("x", 201))
}

// A self-minted key outside the local environment would diverge from the cell's
// durable seed, so the ephemeral fallback is refused there even when the
// dev/fixture provider asks for it — the two conditions live in different
// functions and only this asserts that both are enforced.
func TestLoadSigningKeyNeverSelfMintsOutsideLocal(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)

	_, err := loadSigningKey(context.Background(), vaultSigningBinding(), true, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "durable identity seed")
}

// The dev and fixture identity providers accept unauthenticated identities, so
// selecting one outside the local environment must fail closed at startup.
func TestRequireLocalForDevFixtureProvider(t *testing.T) {
	for _, provider := range []string{"dev", "fixture"} {
		require.Error(t, requireLocalForDevFixtureProvider(provider, false),
			"%s must be refused when not local", provider)
		require.NoError(t, requireLocalForDevFixtureProvider(provider, true),
			"%s must be allowed when local", provider)
	}
	for _, provider := range []string{"workos", "oidc", "header-jwt", ""} {
		require.NoError(t, requireLocalForDevFixtureProvider(provider, false),
			"%q must be allowed regardless of environment", provider)
	}
}

// A header-jwt sign-in that skips the signature check accepts a token anyone
// can write, so it must fail closed at startup wherever the process is
// deployed, and the refusal names the key to remove. Outside a cluster the
// opt-in stays available, and a verifying sign-in is never refused for it.
func TestRefusePerimeterTrustDecodeInCluster(t *testing.T) {
	err := refusePerimeterTrustDecodeInCluster(true, true)
	require.Error(t, err, "decode-only must be refused in a cluster")
	require.Contains(t, err.Error(), "IDENTITY_PERIMETER_TRUST_DECODE")
	require.NoError(t, refusePerimeterTrustDecodeInCluster(true, false), "decode-only stays available outside a cluster")
	require.NoError(t, refusePerimeterTrustDecodeInCluster(false, true), "a verifying sign-in is allowed in a cluster")
	require.NoError(t, refusePerimeterTrustDecodeInCluster(false, false))
}

// The builder applies the refusal on the kubelet's own fact: with the service
// host set, a decode-only header-jwt configuration builds no validator.
func TestHeaderJWTValidatorRefusesDecodeOnlyInCluster(t *testing.T) {
	setIdentityConfiguration(t, "IDENTITY_AUDIENCE", "codefly-app")
	setIdentityConfiguration(t, "IDENTITY_PERIMETER_TRUST_DECODE", "true")

	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if !infra.InCluster() {
		v, err := buildHeaderJWTValidator()
		require.NoError(t, err, "outside a cluster the opt-in still builds")
		require.NotNil(t, v)
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	v, err := buildHeaderJWTValidator()
	require.Error(t, err)
	require.Nil(t, v)
	require.Contains(t, err.Error(), "IDENTITY_PERIMETER_TRUST_DECODE")
}

// TestNoModuleSecretAuthenticatesAMint is the deletion, held behaviourally
// (#1056). The three secret maps are set on every carrier a workspace value can
// arrive by, to digests of a secret the test then presents — and the secret
// mints nothing, because nothing reads them. Only the pod's projected token,
// bound to its running build, does.
func TestNoModuleSecretAuthenticatesAMint(t *testing.T) {
	const tenant = "55555555-5555-4555-8555-555555555555"
	declaration := fmt.Sprintf("documents:%x", sha256.Sum256([]byte("identity-secret")))
	for _, key := range []string{"MODULE_IDENTITY_SECRETS", "MODULE_REGISTRATION_SECRETS", "SOLUTION_REGISTRATION_SECRETS"} {
		t.Setenv(key, declaration)
		t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__FEDERATION__"+key, declaration)
		t.Setenv("CODEFLY__WORKSPACE_SECRET_CONFIGURATION__FEDERATION__"+key, declaration)
	}
	service, err := business.NewService(nil)
	require.NoError(t, err)
	registry, err := moduleregistrytest.Parse(
		`{"documents":{"workload":{"service_account":"documents","namespace":"acme-prod","container":"app"},"tenant":"` + tenant + `"}}`)
	require.NoError(t, err)
	principal := business.ModulePrincipalID("documents")
	grant := registry[principal]
	grant.PresenceBinding = "acme.test.documents"
	registry[principal] = grant
	scope := business.FullInstallationScope(grant)
	installations := &installationtest.Store{}
	_, err = installations.InstallSolution(context.Background(), &business.InstallSolutionParams{OrgID: tenant, RegistryPrincipalID: principal, RegistryBindingID: grant.PresenceBinding, Scope: &scope})
	require.NoError(t, err)
	service.SetModuleAuthorityReads(installations, nil)
	service.SetModuleCapabilities(nil, nil, registry)
	cluster := executiontest.New()
	service.SetExecutionBinding(cluster)
	token := cluster.Run(executiontest.Workload{Namespace: "acme-prod", ServiceAccount: "documents", Container: "app"})

	_, err = service.ModuleAuthorizeWorkContext(context.Background(), "documents", "identity-secret")
	require.ErrorIs(t, err, business.ErrModuleIdentityDenied, "a secret is not a token, and nothing reads the secret maps")
	require.ErrorIs(t, err, business.ErrExecutionTokenRejected)

	authority, err := service.ModuleAuthorizeWorkContext(context.Background(), "documents", token)
	require.NoError(t, err)
	require.Equal(t, business.ModulePrincipalID("documents"), authority.PrincipalID)
	require.Equal(t, tenant, authority.Tenant)
	require.Equal(t, "acme-prod", authority.Execution.Namespace)
	require.Equal(t, "documents", authority.Execution.ServiceAccount)
}

// keyServiceBackend selects the key-service backend on both carriers, for the
// same reason keyCustody sets both: workspaceEnv prefers the group, and under
// `codefly ci run` the group is populated from this module's own local defaults.
func keyServiceBackend(t *testing.T, backend string) {
	t.Helper()
	t.Setenv("KEY_SERVICE_BACKEND", backend)
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__KEY_SERVICE__KEY_SERVICE_BACKEND", backend)
}

// vaultGroupDelivered puts the `vault` group back on both carriers after
// clearVaultBinding emptied it. A hosted boot on the vault backend now refuses
// an EMPTY group before it looks at any single key in it
// (requireVaultGroup/TestAWithdrawnVaultGroupIsRefusedByItsOwnReason), so a
// test about one of those keys has to deliver the group or it passes on the
// group's refusal instead of its own subject.
func vaultGroupDelivered(t *testing.T) {
	t.Helper()
	t.Setenv("VAULT_AUTH_METHOD", "approle")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__VAULT__VAULT_AUTH_METHOD", "approle")
}

// A hosted boot that names no key service refuses by name. The two backends have
// opposite custody models — one runs a stateful secrets store the cell unseals
// and credentials, the other uses non-exportable cloud keys and the workload's
// own identity — so inheriting either by default would mean reaching a key
// service nobody chose. Driven through doWork, because a guard that only the
// helper's test reaches is one a later edit can delete from startup silently.
func TestStartupRefusesAHostedBootWithNoKeyServiceBackend(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)
	t.Setenv("CODEFLY__ENVIRONMENT", "hosted")
	keyCustody(t, "platform-cli seed-identity example-cell")

	_, err := doWork(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "KEY_SERVICE_BACKEND is required outside the local environment")
	require.Contains(t, err.Error(), "key-service")
}

// `kms` cannot hold the signing key, and the refusal says so by name rather than
// leaving the Work Context authority to answer every RPC with a configuration
// error and the delegation minter to fall back to its v1 HMAC.
func TestStartupRefusesACloudKMSSigningBackend(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)
	t.Setenv("CODEFLY__ENVIRONMENT", "hosted")
	keyCustody(t, "platform-cli seed-identity example-cell")
	keyServiceBackend(t, "vault")
	t.Setenv("KEY_SERVICE_SIGNING_BACKEND", "kms")
	t.Setenv("CODEFLY__WORKSPACE_CONFIGURATION__KEY_SERVICE__KEY_SERVICE_SIGNING_BACKEND", "kms")

	_, err := doWork(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "KEY_SERVICE_SIGNING_BACKEND=kms is not supported yet")
	require.Contains(t, err.Error(), "crypto.Signer")
	require.Contains(t, err.Error(), "kms-wrapped",
		"the refusal must name the shape that DOES run with no secrets store today")
}

// The call site, not just the helper. The helper's own test stays green when
// somebody deletes the call from startup, which is how a guard becomes
// decorative — so this drives doWork itself with hosted carriers and no custody
// command, and the refusal has to come back from the real boot path.
//
// It is reachable without a database only because the check runs before any
// dependency is acquired. If a future edit moves it back down, this test starts
// failing on a connection error instead, which is the right kind of noisy.
func TestStartupRefusesAHostedBootWithNoCustodyCommand(t *testing.T) {
	clearAuthProviderEnvironment(t)
	clearVaultBinding(t)
	t.Setenv("CODEFLY__ENVIRONMENT", "hosted")
	// A hosted boot with no key-service backend selected refuses on THAT first
	// (TestStartupRefusesAHostedBootWithNoKeyServiceBackend covers it), so the
	// backend is selected here: otherwise the earlier guard fires and this test
	// passes without ever reaching the custody requirement it is about.
	keyServiceBackend(t, "vault")
	// Same reason, one guard later: an empty `vault` group is refused as a
	// withdrawn group before any key in it is read.
	vaultGroupDelivered(t)

	_, err := doWork(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "VAULT_KEY_CUSTODY is required outside the local environment",
		"doWork must refuse a hosted boot with no custody command, from the startup path and not only from the helper")

	// With it set, startup gets past this check — so the assertion above is
	// about the custody requirement and not about doWork failing for any reason.
	keyCustody(t, "platform-cli seed-identity example-cell")
	_, err = doWork(context.Background())
	if err != nil {
		require.NotContains(t, err.Error(), "VAULT_KEY_CUSTODY is required",
			"a supplied custody command must satisfy the check")
	}
}
