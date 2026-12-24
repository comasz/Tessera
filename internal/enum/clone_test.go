package enum

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

var (
	timeType = reflect.TypeFor[time.Time]()
	addrType = reflect.TypeFor[netip.Addr]()
)

// fillEvery sets every field of v to a value of its own: lists get two entries,
// optional parts are present, text and numbers are different everywhere. A kind
// of field this does not know fails the test, so a new kind of field in a run has
// to be thought about here and in Clone together.
func fillEvery(t *testing.T, v reflect.Value, n *int) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		switch v.Type() {
		case timeType:
			*n++
			v.Set(reflect.ValueOf(time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC).Add(time.Duration(*n) * time.Second)))
			return
		case addrType:
			*n++
			v.Set(reflect.ValueOf(netip.AddrFrom4([4]byte{192, 0, 2, byte(*n % 250)}))) //nolint:gosec // a small test counter
			return
		}
		for i := range v.NumField() {
			if !v.Type().Field(i).IsExported() {
				t.Fatalf("%s has a field %s that is not exported, so a copy cannot be proved deep", v.Type(), v.Type().Field(i).Name)
			}
			fillEvery(t, v.Field(i), n)
		}
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 2, 2)
		for i := range 2 {
			fillEvery(t, s.Index(i), n)
		}
		v.Set(s)
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		fillEvery(t, p.Elem(), n)
		v.Set(p)
	case reflect.String:
		*n++
		v.SetString("s" + strconv.Itoa(*n))
	case reflect.Int:
		*n++
		v.SetInt(int64(*n))
	case reflect.Bool:
		v.SetBool(true)
	default:
		t.Fatalf("a %s field (%s) in a run: say how Clone copies it", v.Kind(), v.Type())
	}
}

// sharedMemory lists the places where two values of one type hold the same list or
// the same part, so a change through one is seen through the other.
func sharedMemory(a, b reflect.Value, path string) []string {
	var out []string
	switch a.Kind() {
	case reflect.Struct:
		if a.Type() == timeType || a.Type() == addrType {
			return nil
		}
		for i := range a.NumField() {
			out = append(out, sharedMemory(a.Field(i), b.Field(i), path+"."+a.Type().Field(i).Name)...)
		}
	case reflect.Slice:
		if a.Len() > 0 && b.Len() > 0 && a.Pointer() == b.Pointer() {
			out = append(out, path)
		}
		for i := 0; i < a.Len() && i < b.Len(); i++ {
			out = append(out, sharedMemory(a.Index(i), b.Index(i), fmt.Sprintf("%s[%d]", path, i))...)
		}
	case reflect.Pointer:
		if !a.IsNil() && !b.IsNil() {
			if a.Pointer() == b.Pointer() {
				out = append(out, path)
			}
			out = append(out, sharedMemory(a.Elem(), b.Elem(), path+"*")...)
		}
	}
	return out
}

func TestACloneOfARunWithEveryFieldFilledIsEqualAndSharesNothing(t *testing.T) {
	// Filled by reflection, so a field added to a record later is covered the day it
	// is added: a list or part that Clone forgets is the same memory in both, and
	// shows up here with its path.
	var r Run
	n := 0
	fillEvery(t, reflect.ValueOf(&r).Elem(), &n)
	c := r.Clone()
	if !reflect.DeepEqual(r, c) {
		t.Fatal("the clone is not equal to the run it was made from")
	}
	if shared := sharedMemory(reflect.ValueOf(r), reflect.ValueOf(c), "Run"); len(shared) != 0 {
		t.Errorf("the clone shares memory with the run at: %v", shared)
	}
}

func TestACloneOfARealRunIsEqualAndSharesNothing(t *testing.T) {
	r := richRun(t)
	c := r.Clone()
	if !reflect.DeepEqual(r, c) {
		t.Fatal("the clone is not equal to the run it was made from")
	}
	if shared := sharedMemory(reflect.ValueOf(r), reflect.ValueOf(c), "Run"); len(shared) != 0 {
		t.Errorf("the clone shares memory with the run at: %v", shared)
	}
	if c.Validate() != nil {
		t.Errorf("a clone of a valid run is not valid: %v", c.Validate())
	}
}

func TestSharedMemoryIsSeenWhereItIs(t *testing.T) {
	// The detector above is only worth anything if it can fail: a shallow copy has
	// to be reported, in every kind of place a run keeps a list or an optional part.
	var r Run
	n := 0
	fillEvery(t, reflect.ValueOf(&r).Elem(), &n)
	shallow := r
	got := sharedMemory(reflect.ValueOf(r), reflect.ValueOf(shallow), "Run")
	for _, want := range []string{
		"Run.Liveness.StepInfo.Audit.Lines",
		"Run.Liveness.StepInfo.Audit.Problems",
		"Run.Liveness.Result.Hosts",
		"Run.Services.Result.Hosts[0].Ports[0].Service",
		"Run.Services.Result.Hosts[0].Ports[0].Service*.TLS",
		"Run.Services.Result.Hosts[0].Ports[0].Service*.TLS*.Certificate",
		"Run.Services.Result.Hosts[0].Ports[0].Service*.TLS*.Certificate*.Names",
		"Run.Web.Result.Hosts[0].Endpoints[0].Page",
		"Run.Web.Result.Hosts[0].Endpoints[0].Page*.Headers",
		"Run.Web.Result.Hosts[0].Endpoints[0].Page*.Redirect",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("a shallow copy was not reported at %s (reported: %v)", want, got)
		}
	}
	// And a copy that shares nothing is not reported at all.
	if s := sharedMemory(reflect.ValueOf(r), reflect.ValueOf(r.Clone()), "Run"); len(s) != 0 {
		t.Errorf("reported %v for a deep copy", s)
	}
}

// scribble changes every list and every part of a run it can reach: the entries,
// the lists themselves (by sorting them the wrong way round, which is what a check
// that "tidies" a list does) and the optional parts.
func scribble(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		if v.Type() == timeType || v.Type() == addrType {
			return
		}
		for i := range v.NumField() {
			scribble(v.Field(i))
		}
	case reflect.Slice:
		for i := range v.Len() {
			scribble(v.Index(i))
		}
		if v.Len() > 1 {
			reflect.Swapper(v.Interface())(0, v.Len()-1)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			scribble(v.Elem())
		}
	case reflect.String:
		v.SetString("scribbled")
	case reflect.Int:
		v.SetInt(-1)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	}
}

func TestChangingACloneLeavesTheRunAndTheOtherCopiesAsTheyWere(t *testing.T) {
	r := richRun(t)
	pristine := r.Clone()
	a, b := r.Clone(), r.Clone()
	scribble(reflect.ValueOf(&a).Elem())
	if reflect.DeepEqual(a, r) {
		t.Fatal("the scribble changed nothing, so this test proves nothing")
	}
	if !reflect.DeepEqual(r, pristine) {
		t.Error("changing a clone changed the run it came from")
	}
	if !reflect.DeepEqual(b, pristine) {
		t.Error("changing a clone changed another clone")
	}
	// And the other way: changing the run leaves a clone taken before alone.
	scribble(reflect.ValueOf(&r).Elem())
	if !reflect.DeepEqual(b, pristine) {
		t.Error("changing the run changed a clone taken before")
	}
}

func TestACloneKeepsAnEmptyListEmptyAndAMissingOneMissing(t *testing.T) {
	// DeepEqual tells nil from empty, and so does the stored form's reader, so a
	// clone must not turn one into the other.
	if !reflect.DeepEqual(Run{}.Clone(), Run{}) {
		t.Error("the clone of an empty run is not an empty run")
	}
	r := Run{}
	r.Liveness.Result.Hosts = []Host{{Sources: nil, Addrs: []netip.Addr{}, Tried: []int{}}}
	r.Services.Result.Hosts = []HostServices{{Ports: []PortResult{{Service: &Service{TLS: &TLSInfo{Certificate: &CertInfo{Names: []string{}}}}}, {}}}}
	r.Web.Result.Hosts = []HostWeb{{Endpoints: []EndpointResult{{Page: &WebPage{Headers: []HeaderFact{}}}, {}}}}
	c := r.Clone()
	if !reflect.DeepEqual(r, c) {
		t.Fatalf("a clone is not equal:\n%+v\n%+v", r, c)
	}
	h := c.Liveness.Result.Hosts[0]
	if h.Sources != nil || h.Addrs == nil || h.Tried == nil {
		t.Errorf("nil and empty lists were not kept as they were: %+v", h)
	}
	if c.Services.Result.Hosts[0].Ports[1].Service != nil || c.Web.Result.Hosts[0].Endpoints[1].Page != nil {
		t.Error("a missing part became a present one")
	}
}
