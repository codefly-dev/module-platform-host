package adapters

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// What the audit and notification services answer a module from what the
// core answered about it (callingModule, servedStatus). The core's question
// answers three ways: served, refused, and the store could not be read. The
// third is no refusal (domain.CodeOf answers false), and read as "served" an
// outage of the store would admit every module this host holds.
func TestACallingModuleIsAdmittedOnlyOnTheCoresAnswer(t *testing.T) {
	ctx := context.Background()
	t.Run("served is admitted", func(t *testing.T) {
		require.NoError(t, servedStatus(ctx, nil))
	})
	t.Run("the core's refusal is answered as it stands", func(t *testing.T) {
		err := servedStatus(ctx, domain.Refuse("example-module is not served"))
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Contains(t, status.Convert(err).Message(), "example-module is not served")
	})
	t.Run("a store that did not answer admits nothing, is Unavailable, and tells the module nothing of the store", func(t *testing.T) {
		store := errors.New("failed to connect to store-primary: connection refused")
		err := servedStatus(ctx, fmt.Errorf("authority: whether this host serves example-module could not be read: %w", store))
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.NotContains(t, status.Convert(err).Message(), "store-primary")
		require.NotContains(t, status.Convert(err).Message(), "example-module")
	})
}
