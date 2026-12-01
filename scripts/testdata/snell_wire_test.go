package snell

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	snellproto "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type wireEcho struct{}

func (wireEcho) NewConnectionEx(ctx context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	var err error
	defer func() {
		if onClose != nil {
			onClose(err)
		}
	}()
	name, ok := auth.UserFromContext[string](ctx)
	if !ok {
		err = errors.New("missing authenticated identity")
		return
	}
	data := make([]byte, 4)
	if _, err = io.ReadFull(conn, data); err != nil {
		return
	}
	// Wait for the client's logical EOF, then send the echo. The protocol
	// server owns transport closure and reuse-session completion.
	var tail [1]byte
	if n, e := conn.Read(tail[:]); n != 0 || !errors.Is(e, io.EOF) {
		err = errors.New("missing logical EOF after request")
		return
	}
	_, err = conn.Write([]byte(name + ":" + string(data)))
}

func (wireEcho) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

var _ snellproto.Handler = wireEcho{}

func TestLegacySnellWire(t *testing.T) {
	psk := []byte(strings.Repeat("p", 64))
	a := []byte(strings.Repeat("a", 64))
	b := []byte(strings.Repeat("b", 64))
	names := []string{"user-a", "user-b"}
	keys := [][]byte{a, b}
	for _, version := range []string{"v5", "v6"} {
		t.Run(version, func(t *testing.T) {
			var server snellproto.Service
			var makeClient func([]byte) (snellproto.Method, error)
			switch version {
			case "v5":
				s, err := snellv5.NewMultiService[string](snellv5.ServiceOptions{
					PSK: psk, ObfsMode: snellproto.ObfsModeNone, Handler: wireEcho{},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err = s.UpdateUsers(names, keys); err != nil {
					t.Fatal(err)
				}
				server = s
				makeClient = func(key []byte) (snellproto.Method, error) {
					return snellv4.NewClient(snellv4.ClientOptions{PSK: psk, UserKey: key, ObfsMode: snellproto.ObfsModeNone})
				}
			case "v6":
				s, err := snellv6.NewMultiService[string](snellv6.ServerOptions{
					PSK: psk, Mode: snellv6.ModeDefault, Handler: wireEcho{},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err = s.UpdateUsers(names, keys); err != nil {
					t.Fatal(err)
				}
				server = s
				makeClient = func(key []byte) (snellproto.Method, error) {
					return snellv6.NewClient(snellv6.ClientOptions{PSK: psk, UserKey: key, Mode: snellv6.ModeDefault})
				}
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			for _, tc := range []struct {
				label string
				key   []byte
				want  string
			}{
				{"valid-a", a, "user-a:ping"},
				{"valid-b", b, "user-b:ping"},
				{"missing-userkey", nil, ""},
				{"wrong-userkey", []byte(strings.Repeat("z", 64)), ""},
			} {
				t.Run(tc.label, func(t *testing.T) {
					result := make(chan error, 1)
					// A bounded accept/connection lifetime keeps failure cases finite.
					if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatal(err)
					}
					go func() {
						raw, err := ln.Accept()
						if err != nil {
							result <- err
							return
						}
						defer raw.Close()
						_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
						source := M.ParseSocksaddrHostPort("127.0.0.1", uint16(raw.RemoteAddr().(*net.TCPAddr).Port))
						ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
						defer cancel()
						result <- server.NewConnection(ctx, raw, source, func(error) {})
					}()
					client, err := makeClient(tc.key)
					if err != nil {
						t.Fatal(err)
					}
					raw, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer raw.Close()
					_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
					conn, err := client.DialConn(raw, M.ParseSocksaddrHostPort("127.0.0.1", 9))
					if err == nil {
						defer conn.Close()
						_, err = conn.Write([]byte("ping"))
						if err == nil && tc.want != "" {
							err = N.CloseWrite(conn)
						}
					}
					if tc.want != "" {
						if err != nil {
							t.Fatal(err)
						}
						response := make([]byte, len(tc.want))
						if _, err = io.ReadFull(conn, response); err != nil || string(response) != tc.want {
							t.Fatalf("wrong authenticated identity or payload: %q, %v", response, err)
						}
						var tail [1]byte
						if n, e := conn.Read(tail[:]); n != 0 || !errors.Is(e, io.EOF) {
							t.Fatalf("expected logical EOF, got %d, %v", n, e)
						}
						_ = raw.Close()
						select {
						case err = <-result:
							if err != nil {
								t.Fatal(err)
							}
						case <-time.After(9 * time.Second):
							t.Fatal("server did not complete logical session")
						}
					} else {
						if err == nil {
							one := make([]byte, 1)
							n, readErr := conn.Read(one)
							if readErr == nil || n != 0 {
								t.Fatal("unauthorized client received a response")
							}
						}
						select {
						case err = <-result:
							if !errors.Is(err, snellproto.ErrBadUserKey) {
								t.Fatalf("expected explicit authentication failure, got %v", err)
							}
						case <-time.After(6 * time.Second):
							t.Fatal("server failed to reject unauthorized connection")
						}
					}
				})
			}
		})
	}
}
