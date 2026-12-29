package enum

import "slices"

// Clone returns a copy of the run that shares no memory with it: every list and
// every optional part is copied, so changing one copy (sorting a list in place,
// appending to it, editing an entry) cannot change the other. A reader that is
// handed a run to look at and might change it by mistake is handed a clone.
//
// An empty list stays empty and a missing one stays missing, so a clone is equal
// to the run it came from in every way a test can tell.
func (r Run) Clone() Run {
	r.Liveness.Audit = r.Liveness.Audit.clone()
	r.Liveness.Result.Hosts = cloneEach(r.Liveness.Result.Hosts, Host.clone)

	r.Services.Audit = r.Services.Audit.clone()
	r.Services.Result.Hosts = cloneEach(r.Services.Result.Hosts, HostServices.clone)

	r.Web.Audit = r.Web.Audit.clone()
	r.Web.Result.Hosts = cloneEach(r.Web.Result.Hosts, HostWeb.clone)

	r.TLS.Audit = r.TLS.Audit.clone()
	r.TLS.Result.Hosts = cloneEach(r.TLS.Result.Hosts, HostOffers.clone)
	return r
}

// cloneEach copies a list by copying each entry with each. A nil list stays nil.
func cloneEach[T any](s []T, each func(T) T) []T {
	if s == nil {
		return nil
	}
	out := make([]T, len(s))
	for i, v := range s {
		out[i] = each(v)
	}
	return out
}

// clonePart copies an optional part. A missing part stays missing.
func clonePart[T any](p *T, each func(T) T) *T {
	if p == nil {
		return nil
	}
	v := each(*p)
	return &v
}

func (a AuditCheck) clone() AuditCheck {
	a.Lines = slices.Clone(a.Lines)
	a.Problems = slices.Clone(a.Problems)
	return a
}

func (h Host) clone() Host {
	h.Sources = slices.Clone(h.Sources)
	h.Addrs = slices.Clone(h.Addrs)
	h.Tried = slices.Clone(h.Tried)
	return h
}

func (h HostServices) clone() HostServices {
	h.Sources = slices.Clone(h.Sources)
	h.Ports = cloneEach(h.Ports, PortResult.clone)
	return h
}

func (p PortResult) clone() PortResult {
	p.Service = clonePart(p.Service, Service.clone)
	return p
}

func (s Service) clone() Service {
	s.TLS = clonePart(s.TLS, TLSInfo.clone)
	return s
}

func (t TLSInfo) clone() TLSInfo {
	t.Certificate = clonePart(t.Certificate, CertInfo.clone)
	return t
}

func (c CertInfo) clone() CertInfo {
	c.Names = slices.Clone(c.Names)
	return c
}

func (h HostWeb) clone() HostWeb {
	h.Sources = slices.Clone(h.Sources)
	h.Endpoints = cloneEach(h.Endpoints, EndpointResult.clone)
	return h
}

func (e EndpointResult) clone() EndpointResult {
	e.Page = clonePart(e.Page, WebPage.clone)
	return e
}

func (p WebPage) clone() WebPage {
	p.Headers = slices.Clone(p.Headers)
	p.Redirect = clonePart(p.Redirect, RedirectFact.clone)
	return p
}

func (h HostOffers) clone() HostOffers {
	h.Sources = slices.Clone(h.Sources)
	h.Ports = cloneEach(h.Ports, PortOffers.clone)
	return h
}

func (p PortOffers) clone() PortOffers {
	p.Offers = slices.Clone(p.Offers)
	return p
}

// clone copies a redirect. It holds no list or part, so a value copy is a full one;
// it is here so that every part of a page is copied the same way.
func (r RedirectFact) clone() RedirectFact { return r }
