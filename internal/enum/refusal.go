package enum

import (
	"errors"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/transport"
)

// These two say what a failed ask means for the rest of a run. Every check in
// this package that asks the transport for something reads its errors the same
// way, so they live here and not in any one check.

// endsName reports whether err settles the name for every port: the transport
// refused it, the rate limit held it back, the transport will not build the
// request, or the name does not exist. Trying the next port would be asking again.
func endsName(err error) bool {
	return errors.Is(err, transport.ErrRefused) || errors.Is(err, transport.ErrRateLimited) ||
		errors.Is(err, transport.ErrInvalidRequest) || errors.Is(err, transport.ErrNoSuchHost)
}

// aboutOneName reports whether a refusal concerns only the name it was for: the
// warrant does not cover it, or it points at an address the warrant does not
// permit. Any other refusal (the warrant is not active, it is unknown, the tier
// or an approval does not fit, the audit record could not be written) applies to
// every name, and a reason this package does not know is treated that way too, so
// the run stops rather than ask the engine again and again.
func aboutOneName(err error) bool {
	return errors.Is(err, authz.ErrOutOfScope) || errors.Is(err, authz.ErrAddressNotPermitted)
}
