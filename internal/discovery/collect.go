package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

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

// parser turns one kind of answer into candidates.
type parser func(r io.Reader, domain string, lim Limits) (Result, error)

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
	return collect(ctx, a, settings.SourceCertificateTransparency, ParseCT, lim)
}

// CollectPassiveDNS asks the passive DNS source about the asker's subject and
// turns the answer into unverified candidates, under the same rules as
// CollectCT: the transport decides and records the lookup, a refusal returns
// nothing, a cut answer is marked Truncated, and an answer that is not made of
// passive DNS records is an error. Addresses in the answer are never kept and
// nothing in it is resolved or contacted.
func CollectPassiveDNS(ctx context.Context, a Asker, lim Limits) (Result, error) {
	return collect(ctx, a, settings.SourcePassiveDNS, ParsePassiveDNS, lim)
}

// CollectPublicRecords asks the public records source about the asker's subject
// and turns the registration record into unverified candidates, under the same
// rules as the other collectors: the transport decides and records the lookup,
// a refusal returns nothing, a cut answer is marked Truncated, and an answer
// that is not a registration record for exactly this domain is an error. The
// record can carry personal data, so only the domain and the name servers at or
// below it are read; nothing else in it is kept, and nothing it names is
// resolved or contacted.
func CollectPublicRecords(ctx context.Context, a Asker, lim Limits) (Result, error) {
	return collect(ctx, a, settings.SourcePublicRecords, ParsePublicRecord, lim)
}

// collect is the one way an answer becomes a result, so every source is held to
// the same checks: the subject is read from the asker, the answer must come
// from the source that was asked, and a cut answer is marked whatever the
// parser made of it.
func collect(ctx context.Context, a Asker, source string, parse parser, lim Limits) (Result, error) {
	subject := a.Subject()
	ans, err := a.Fetch(ctx, source)
	if err != nil {
		return Result{}, err
	}
	if ans == nil {
		return Result{}, errors.New("the source gave no answer")
	}
	if ans.Source != source {
		return Result{}, fmt.Errorf("asked %s and was answered as %q", source, ans.Source)
	}
	res, err := parse(bytes.NewReader(ans.Body), subject, lim)
	if err != nil {
		return Result{}, fmt.Errorf("the %s answer for %s could not be read: %w", ans.Source, subject, err)
	}
	if ans.Truncated {
		res.Truncated = true
	}
	return res, nil
}
