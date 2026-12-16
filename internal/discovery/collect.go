package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// Asker is what a collector needs from the transport: the domain a check is
// about and a way to ask a named source about it. *transport.Sources is the
// real one. The collector never sees a URL, a header or a socket, so it cannot
// ask anything else, or anyone else.
type Asker interface {
	// Subject is the domain the lookups are about.
	Subject() string
	// Fetch asks the named source about the subject.
	Fetch(ctx context.Context, name string) (*transport.SourceAnswer, error)
}

var _ Asker = (*transport.Sources)(nil)

// LimitsFrom takes the parser limits from the discovery settings.
func LimitsFrom(s settings.DiscoverySettings) Limits {
	return Limits{MaxRecords: s.MaxRecords, MaxCandidates: s.MaxCandidates}
}

// CollectCT asks the certificate transparency source about the asker's subject
// and turns the answer into unverified candidates.
//
// The request, its authorization and its audit record all happen inside the
// transport. A refusal comes back as the transport's error (wrapping
// transport.ErrRefused) and nothing is parsed. An answer that was cut at the
// transport's size limit is parsed as far as it goes and the result is marked
// Truncated. Whatever the answer says, the candidates are only names at or
// below the subject, and none is contacted or added to a scope because of it.
func CollectCT(ctx context.Context, a Asker, lim Limits) (Result, error) {
	subject := a.Subject()
	ans, err := a.Fetch(ctx, settings.SourceCertificateTransparency)
	if err != nil {
		return Result{}, err
	}
	if ans == nil {
		return Result{}, errors.New("the source gave no answer")
	}
	if ans.Source != settings.SourceCertificateTransparency {
		return Result{}, fmt.Errorf("asked %s and was answered as %q", settings.SourceCertificateTransparency, ans.Source)
	}
	res, err := ParseCT(bytes.NewReader(ans.Body), subject, lim)
	if err != nil {
		return Result{}, fmt.Errorf("the %s answer for %s could not be read: %w", ans.Source, subject, err)
	}
	if ans.Truncated {
		res.Truncated = true
	}
	return res, nil
}
