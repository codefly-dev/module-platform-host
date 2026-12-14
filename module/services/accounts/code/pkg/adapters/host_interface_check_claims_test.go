package adapters

// Check answers the capability's claims unchanged. Both shipped enforcers
// authenticate the Work Context themselves and compare what they read to what
// Check answered, claim for claim (enforce.Enforcer: proto.Equal of the two):
// a host that rebuilt the context field by field, or answered it in a binding
// that dropped a claim, would have every call it admitted refused by them.

import (
	"context"
	"fmt"
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

// asCore reads a context answered in this host's binding of the contract as
// the core's type, over the wire, as an enforcer reads it.
func asCore(t *testing.T, answered *authorityv1.WorkContextV1) *basev1.WorkContextV1 {
	t.Helper()
	raw, err := proto.Marshal(answered)
	require.NoError(t, err)
	out := &basev1.WorkContextV1{}
	require.NoError(t, proto.Unmarshal(raw, out))
	return out
}

// populate sets every field of m, to any depth, to a value that is not its
// zero: a conversion that dropped any one of them changes the message.
func populate(m protoreflect.Message, depth int) {
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if fd.ContainingOneof() != nil && fd.ContainingOneof().Fields().Get(0) != fd {
			continue
		}
		scalar := func() protoreflect.Value {
			n := i + 1 + depth
			switch fd.Kind() {
			case protoreflect.BoolKind:
				return protoreflect.ValueOfBool(true)
			case protoreflect.StringKind:
				return protoreflect.ValueOfString(fmt.Sprintf("%s-%d", fd.Name(), depth))
			case protoreflect.BytesKind:
				return protoreflect.ValueOfBytes([]byte(fd.Name()))
			case protoreflect.EnumKind:
				values := fd.Enum().Values()
				return protoreflect.ValueOfEnum(values.Get(values.Len() - 1).Number())
			case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
				return protoreflect.ValueOfInt32(int32(n))
			case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
				return protoreflect.ValueOfUint32(uint32(n))
			case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
				return protoreflect.ValueOfInt64(int64(n))
			case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
				return protoreflect.ValueOfUint64(uint64(n))
			case protoreflect.FloatKind:
				return protoreflect.ValueOfFloat32(float32(n))
			default:
				return protoreflect.ValueOfFloat64(float64(n))
			}
		}
		message := fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind
		switch {
		case fd.IsMap():
			entries := m.Mutable(fd).Map()
			key := protoreflect.ValueOfString("key").MapKey()
			if fd.MapKey().Kind() != protoreflect.StringKind {
				continue
			}
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				if depth < 4 {
					populate(entries.Mutable(key).Message(), depth+1)
				}
			} else if fd.MapValue().Kind() == protoreflect.StringKind {
				entries.Set(key, protoreflect.ValueOfString("value"))
			}
		case fd.IsList() && message:
			if depth < 4 {
				populate(m.Mutable(fd).List().AppendMutable().Message(), depth+1)
			}
		case fd.IsList():
			m.Mutable(fd).List().Append(scalar())
		case message:
			if depth < 4 {
				populate(m.Mutable(fd).Message(), depth+1)
			}
		default:
			m.Set(fd, scalar())
		}
	}
}

// TestACheckedContextReachesTheWireClaimForClaim holds the one conversion
// Check answers through (workContextToWire): every claim the core's type
// holds, and one a later contract adds that this host's binding does not know
// yet, read back equal and in the same bytes.
func TestACheckedContextReachesTheWireClaimForClaim(t *testing.T) {
	claims := &basev1.WorkContextV1{}
	populate(claims.ProtoReflect(), 0)
	// A claim this host's binding has no field for.
	claims.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 19999, protowire.BytesType), "a claim of a later contract"))
	set := 0
	claims.ProtoReflect().Range(func(protoreflect.FieldDescriptor, protoreflect.Value) bool { set++; return true })
	require.Equal(t, claims.ProtoReflect().Descriptor().Fields().Len()-oneofAlternatives(claims.ProtoReflect().Descriptor()), set,
		"every claim of the Work Context is populated, so none can be dropped unseen")

	answered, err := workContextToWire(claims)
	require.NoError(t, err)
	back := asCore(t, answered)
	require.True(t, proto.Equal(claims, back), "the answered context is not the checked one:\n checked:  %v\n answered: %v", claims, back)
	want, err := proto.MarshalOptions{Deterministic: true}.Marshal(claims)
	require.NoError(t, err)
	got, err := proto.MarshalOptions{Deterministic: true}.Marshal(back)
	require.NoError(t, err)
	require.Equal(t, want, got, "the answered context is not the checked one byte for byte")
}

// oneofAlternatives counts the fields populate leaves unset because another
// member of their oneof is set.
func oneofAlternatives(d protoreflect.MessageDescriptor) int {
	n := 0
	for i := 0; i < d.Oneofs().Len(); i++ {
		n += d.Oneofs().Get(i).Fields().Len() - 1
	}
	return n
}

// testCheckAnswersTheTokensClaims holds Check, over this host's store and
// handlers, to the same thing for capabilities the core signed: what it
// answers is what the token carries, read from the token itself.
func testCheckAnswersTheTokensClaims(t *testing.T, ctx context.Context, client authorityv1.AuthorityServiceClient, tokens map[string]struct{ Token, Audience, Method string }) {
	t.Run("Check answers the claims the token carries, unchanged", func(t *testing.T) {
		require.NotEmpty(t, tokens)
		for name, k := range tokens {
			carried, err := workcontext.Decode(k.Token)
			require.NoError(t, err, name)
			checked, err := client.Check(ctx, &authorityv1.CheckRequest{Token: k.Token, Audience: k.Audience, Method: k.Method})
			require.NoError(t, err, name)
			answered := asCore(t, checked.GetContext())
			require.True(t, proto.Equal(carried.Context(), answered), "%s: Check answered a context that is not the token's:\n token:    %v\n answered: %v", name, carried.Context(), answered)
			want, err := proto.MarshalOptions{Deterministic: true}.Marshal(carried.Context())
			require.NoError(t, err)
			got, err := proto.MarshalOptions{Deterministic: true}.Marshal(answered)
			require.NoError(t, err)
			require.Equal(t, want, got, "%s: the answered context is not the token's byte for byte", name)
			require.NotEmpty(t, checked.GetDecisionId(), name)
		}
	})
}
