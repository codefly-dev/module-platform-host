//go:build browsersdk

package adapters

import (
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The checked-in browser probe calls the built SDK over a real HTTP socket.
// The receiver is the Accounts authorization handler and its real resolver.
func TestBrowserSDKAndAccountsAgreeOnTheAuthorizationRequest(t *testing.T) {
	withGatewayToken(t)
	server := httptest.NewServer(oauthHandler(t, "any"))
	t.Cleanup(server.Close)
	root := filepath.Join("..", "..", "..", "..", "frontend", "code", "packages", "saas-sdk")
	cmd := exec.CommandContext(t.Context(), "node", "test/integration/browser-oauth.mjs", server.URL)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
}
