package tests

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/nukilabs/http"
	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/http3"
	"github.com/nukilabs/tlsclient"
	"github.com/nukilabs/tlsclient/profiles"
	tls "github.com/nukilabs/utls"
)

type connKey struct{}

type resumptionServer struct {
	mu     sync.Mutex
	states []quic.ConnectionState
	early  []string
	server *http3.Server
	conn   net.PacketConn
}

func startResumptionServer(t *testing.T, addr string, streams int64) *resumptionServer {
	t.Helper()
	conf := tlsConf.Clone()
	conf.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
	s := &resumptionServer{}
	s.server = &http3.Server{
		TLSConfig:  http3.ConfigureTLSConfig(conf),
		QUICConfig: &quic.Config{Allow0RTT: true, MaxIncomingStreams: streams},
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := r.Context().Value(connKey{}).(*quic.Conn)
			s.mu.Lock()
			s.states = append(s.states, c.ConnectionState())
			s.early = append(s.early, r.Method+" "+r.Header.Get("Early-Data"))
			s.mu.Unlock()
			w.Write([]byte("ok"))
		}),
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s.conn, err = net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	go s.server.Serve(s.conn)
	return s
}

func (s *resumptionServer) close() {
	s.server.Close()
	s.conn.Close()
}

func (s *resumptionServer) last(t *testing.T) quic.ConnectionState {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.states) == 0 {
		t.Fatal("no request reached the server")
	}
	return s.states[len(s.states)-1]
}

func (s *resumptionServer) lastEarly() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.early[len(s.early)-1]
}

func resumptionGet(t *testing.T, c *tlsclient.Client, url string) {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.Proto != "HTTP/3.0" || string(body) != "ok" {
		t.Fatalf("unexpected response: %s %q", res.Proto, body)
	}
	c.CloseIdleConnections()
}

func testH3Resumption(t *testing.T, profile profiles.ClientProfile, addr string, earlyData bool) {
	earlyGet := "GET "
	if profile.H3.EarlyDataHeader {
		earlyGet = "GET 1"
	}
	url := "https://" + addr + "/"
	c := tlsclient.New(profile,
		tlsclient.WithTLSConfig(&tls.Config{RootCAs: certPool}),
		tlsclient.WithTransportOptions(tlsclient.TransportOptions{ForceHTTP3: true}),
	)

	s := startResumptionServer(t, addr, 100)
	resumptionGet(t, c, url)
	if state := s.last(t); state.TLS.DidResume || state.Used0RTT {
		t.Fatalf("first connection resumed: %v %v", state.TLS.DidResume, state.Used0RTT)
	}
	for range 3 {
		resumptionGet(t, c, url)
		if state := s.last(t); !state.TLS.DidResume || state.Used0RTT != earlyData {
			t.Fatalf("resumed %v, 0-RTT %v, expected 0-RTT %v", state.TLS.DidResume, state.Used0RTT, earlyData)
		}
		if got := s.lastEarly(); got != earlyGet {
			t.Fatalf("early-data header: %q, expected %q", got, earlyGet)
		}
	}
	res, err := c.Post(url, "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	c.CloseIdleConnections()
	if state := s.last(t); !state.TLS.DidResume || state.Used0RTT != earlyData {
		t.Fatalf("POST: resumed %v, 0-RTT %v, expected 0-RTT %v", state.TLS.DidResume, state.Used0RTT, earlyData)
	}
	if got := s.lastEarly(); got != "POST " {
		t.Fatalf("early-data header: %q", got)
	}
	s.close()

	s = startResumptionServer(t, addr, 10)
	defer s.close()
	resumptionGet(t, c, url)
	if state := s.last(t); !state.TLS.DidResume || state.Used0RTT {
		t.Fatalf("resumed %v, 0-RTT %v after the server lowered its limits", state.TLS.DidResume, state.Used0RTT)
	}
	if got := s.lastEarly(); got != "GET " {
		t.Fatalf("early-data header after rejected 0-RTT: %q", got)
	}
	resumptionGet(t, c, url)
	if state := s.last(t); !state.TLS.DidResume || state.Used0RTT != earlyData {
		t.Fatalf("resumed %v, 0-RTT %v, expected 0-RTT %v", state.TLS.DidResume, state.Used0RTT, earlyData)
	}
}

func TestFirefoxH3Resumption(t *testing.T) {
	testH3Resumption(t, profiles.Firefox162, "localhost:4444", true)
}

func TestChromeH3Resumption(t *testing.T) {
	testH3Resumption(t, profiles.Chrome154, "localhost:4445", true)
}

func TestSafariH3Resumption(t *testing.T) {
	testH3Resumption(t, profiles.Safari26_4, "localhost:4446", true)
}
