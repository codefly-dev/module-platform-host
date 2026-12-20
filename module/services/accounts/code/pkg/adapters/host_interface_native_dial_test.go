//go:build !meshconformance

package adapters

import (
	"testing"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/network"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// The released delegation suite reached its final host checks after 25 minutes
// on hosted Postgres. Leave time for those checks and for runner variation.
// conformanceContext still reserves teardown time from the Go test deadline,
// so the ceiling holds only where go test is given more than it: the Makefile
// and the CI test phase both ask for 45 minutes. Under a shorter -timeout the
// suite ends ninety seconds before that instead.
const conformanceCeiling = 40 * time.Minute

func dialHostFixture(t *testing.T, port uint16) (*grpc.ClientConn, func()) {
	t.Helper()
	conn, err := network.NativeGRPC(network.Native(&basev1.Endpoint{Api: "grpc"}, port), nil)
	require.NoError(t, err)
	return conn, func() { _ = conn.Close() }
}
