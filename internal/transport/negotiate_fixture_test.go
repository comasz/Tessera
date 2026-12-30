package transport

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"time"
)

// ServeTLSNegotiatingDown starts a local TLS server behind address that speaks one
// protocol version, the way an old server does. A hello that offers nothing at or
// below that version is answered with a ServerHello that names it, and nothing
// more: this is what a server written to RFC 5246 appendix E does for a client it
// cannot meet, and it reads the version from the client's hello, not from the
// supported_versions extension. Any other hello is given to a real TLS server held
// to that version, with the one certificate every test server here shares and
// whatever edit sets. The server of the tls package cannot stand in for such a
// server, since it answers a client that offers nothing it speaks with an alert.
// It counts connections and bytes as ServeTLSWith does, and it only exists in test
// builds.
func (f *ProbeFixture) ServeTLSNegotiatingDown(address string, trust bool, version uint16, edit func(*tls.Config)) {
	f.e.t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert, leaf := ts.TLS.Certificates[0], ts.Certificate()
	ts.Close()
	if trust {
		f.e.roots.AddCert(leaf)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}
	if edit != nil {
		edit(cfg)
	}
	ln, err := (&net.ListenConfig{}).Listen(f.e.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		f.e.t.Fatal(err)
	}
	srv := &fixtureServer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.accepted.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				conn := &countingConn{Conn: c, n: &srv.received}
				record, err := readRecordFrom(conn)
				if err != nil {
					return
				}
				buf := make([]byte, 512)
				if lowestVersionInHello(record) > version {
					_, _ = conn.Write(serverHelloAt(version))
					for {
						if _, err := conn.Read(buf); err != nil {
							return
						}
					}
				}
				tc := tls.Server(&replayConn{Conn: conn, pre: record}, cfg)
				if err := tc.HandshakeContext(f.e.t.Context()); err != nil {
					return
				}
				for {
					n, err := tc.Read(buf)
					srv.application.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	f.e.t.Cleanup(func() { _ = ln.Close() })
	f.mu.Lock()
	f.routes[address] = ln.Addr().String()
	f.servers[address] = srv
	f.mu.Unlock()
}

// replayConn gives a server the bytes that were already read from the connection
// before it reads the rest.
type replayConn struct {
	net.Conn
	pre []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// readRecordFrom reads one TLS record, header and body, from c.
func readRecordFrom(c net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	body := make([]byte, int(binary.BigEndian.Uint16(hdr[3:])))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// helloReader reads the fields of a hello from the front of a byte slice. Once a
// read goes past the end it is bad, and everything after it reads as empty.
type helloReader struct {
	b   []byte
	bad bool
}

func (r *helloReader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad, r.b = true, nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *helloReader) u8() int {
	if b := r.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (r *helloReader) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

// lowestVersionInHello is the lowest protocol version a client hello offers, from its
// supported_versions extension, or from the version in its first field when it has
// none. A hello it cannot read offers 0, which no server answers by naming a
// version of its own.
func lowestVersionInHello(record []byte) uint16 {
	if len(record) < 5 {
		return 0
	}
	r := &helloReader{b: record[5:]}
	if r.u8() != 1 { // a ClientHello
		return 0
	}
	r.take(3) // the length of the message
	legacy := r.u16()
	r.take(32)      // the random
	r.take(r.u8())  // the session id
	r.take(r.u16()) // the cipher suites
	r.take(r.u8())  // the compression methods
	if r.bad {
		return 0
	}
	if len(r.b) == 0 {
		return uint16(legacy) //nolint:gosec // read as two bytes
	}
	extBytes := r.take(r.u16())
	if r.bad {
		return 0
	}
	exts := &helloReader{b: extBytes}
	for len(exts.b) > 0 && !exts.bad {
		kind, data := exts.u16(), &helloReader{b: exts.take(exts.u16())}
		if kind != 43 { // supported_versions
			continue
		}
		list := &helloReader{b: data.take(data.u8())}
		lowest := 0xffff
		for len(list.b) > 0 && !list.bad {
			if v := list.u16(); v < lowest {
				lowest = v
			}
		}
		if list.bad || data.bad {
			return 0
		}
		return uint16(lowest) //nolint:gosec // read as two bytes
	}
	return uint16(legacy) //nolint:gosec // read as two bytes
}
