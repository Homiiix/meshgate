package l4

import (
	"net"

	"github.com/xtaci/smux"
)

// carrierMux is the set of operations needed by the existing port forwarder.
type carrierMux interface {
	OpenStream() (net.Conn, error)
	AcceptStream() (net.Conn, error)
	CloseChan() <-chan struct{}
	Close() error
}

type smuxCarrier struct{ *smux.Session }

func (m smuxCarrier) OpenStream() (net.Conn, error) {
	s, err := m.Session.OpenStream()
	if err != nil {
		return nil, err
	}
	return muxStream{s}, nil
}

func (m smuxCarrier) AcceptStream() (net.Conn, error) {
	s, err := m.Session.AcceptStream()
	if err != nil {
		return nil, err
	}
	return muxStream{s}, nil
}

// writevConn offers smux's send loop a vectored write over the carrier socket:
// the frame header and payload go out in one syscall, without the send loop
// copying every payload into its own buffer first.
type writevConn struct{ net.Conn }

func (w writevConn) WriteBuffers(v [][]byte) (int, error) {
	bufs := net.Buffers(v)
	n, err := bufs.WriteTo(w.Conn)
	return int(n), err
}

// wrapWritev enables the vectored write path when the carrier is a socket that
// supports it; framed carriers (WebSocket, TLS records) have to copy anyway.
func wrapWritev(conn net.Conn) net.Conn {
	switch c := conn.(type) {
	case *net.TCPConn:
		return writevConn{c}
	case *net.UnixConn:
		return writevConn{c}
	}
	return conn
}

func newCarrierMux(conn net.Conn, dialer bool, profile string) (carrierMux, error) {
	if control, ok := conn.(*quicControlConn); ok {
		return newQUICMux(control), nil
	}
	open := smux.Server
	if dialer {
		open = smux.Client
	}
	sess, err := open(wrapWritev(conn), smuxConfigFor(profile))
	if err != nil {
		return nil, err
	}
	return smuxCarrier{sess}, nil
}
