package tests

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nukilabs/http"
	"github.com/nukilabs/tlsclient"
	"github.com/nukilabs/tlsclient/profiles"
)

func TestSafariH3Fingerprint(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			JA3Hash       string `json:"ja3_hash"`
			JA4           string `json:"ja4"`
			PeetPrintHash string `json:"peetprint_hash"`
		} `json:"tls"`
		HTTP3 struct {
			Used0RTT          bool     `json:"used_0rtt"`
			SupportsDatagrams bool     `json:"supports_datagrams"`
			AkamaiFingerprint string   `json:"akamai_fingerprint"`
			StreamFingerprint string   `json:"stream_fingerprint"`
			Headers           []string `json:"headers"`
			QUIC              struct {
				Fingerprint string `json:"fingerprint"`
			} `json:"quic"`
			ControlStream []struct {
				Type   string `json:"type"`
				Length int    `json:"length"`
			} `json:"control_stream"`
		} `json:"http3"`
	}
	const (
		ja3Hash       = "3f68b10300f25542c3f67bd3feaa11fc"
		ja4           = "q13d313_55b375c5d22e_6bb9a3ac9a4b"
		peetPrintHash = "20db62bd28e0f51ff2e96396425bc689"
		quicPrint     = "v1|8,0|0|1200|CRYPTO,PADDING|"
		quicSpaces    = "separate" // not reported for resumed connections
		streamPrint   = "0|4|all"
	)

	c := tlsclient.New(profiles.Safari26_4, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
		ForceHTTP3: true,
	}))
	var fp fingerprint
	for i := range 2 {
		req, err := http.NewRequest(http.MethodGet, "https://tls3.peet.ws/api/all", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = http.Header{
			"sec-fetch-dest":    {"document"},
			"user-agent":        {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15"},
			"accept":            {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"sec-fetch-site":    {"none"},
			"sec-fetch-mode":    {"navigate"},
			"accept-language":   {"de-DE,de;q=0.9"},
			"priority":          {"u=0, i"},
			"accept-encoding":   {"gzip, deflate, br, zstd"},
			http.HeaderOrderKey: {"sec-fetch-dest", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "accept-language", "priority", "accept-encoding"},
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.Proto != "HTTP/3.0" {
			t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
		}
		fp = fingerprint{}
		err = json.NewDecoder(res.Body).Decode(&fp)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		c.CloseIdleConnections()

		if fp.HTTP3.Used0RTT != (i == 1) {
			t.Errorf("Connection %d: used 0-RTT: %v", i+1, fp.HTTP3.Used0RTT)
		}
		last := fp.HTTP3.Headers[len(fp.HTTP3.Headers)-1]
		if (last == "early-data: 1") != (i == 1) {
			t.Errorf("Connection %d: last header %q", i+1, last)
		}
		expected := quicPrint
		if i == 0 {
			expected += quicSpaces
		}
		if fp.HTTP3.QUIC.Fingerprint != expected {
			t.Errorf("Expected quic fingerprint %s, got %s", expected, fp.HTTP3.QUIC.Fingerprint)
		}
		if fp.HTTP3.StreamFingerprint != streamPrint {
			t.Errorf("Expected stream fingerprint %s, got %s", streamPrint, fp.HTTP3.StreamFingerprint)
		}
		if fp.HTTP3.SupportsDatagrams {
			t.Error("Expected no datagram support")
		}
		akamai := fp.HTTP3.AkamaiFingerprint
		if !strings.HasPrefix(akamai, "1:16383;7:100;") || !strings.HasSuffix(akamai, "|m,s,a,p") {
			t.Errorf("Unexpected akamai fingerprint %s", akamai)
		}
		if len(fp.HTTP3.ControlStream) != 1 || fp.HTTP3.ControlStream[0].Type != "SETTINGS" {
			t.Errorf("Unexpected control stream %+v", fp.HTTP3.ControlStream)
		}
	}

	if fp.TLS.JA3Hash != ja3Hash {
		t.Errorf("Expected ja3 hash %s, got %s", ja3Hash, fp.TLS.JA3Hash)
	}
	if fp.TLS.JA4 != ja4 {
		t.Errorf("Expected ja4 %s, got %s", ja4, fp.TLS.JA4)
	}
	if fp.TLS.PeetPrintHash != peetPrintHash {
		t.Errorf("Expected peetprint hash %s, got %s", peetPrintHash, fp.TLS.PeetPrintHash)
	}
}

func TestSafariVersions(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			PeetPrintHash string `json:"peetprint_hash"`
			Extensions    []struct {
				Parameters []struct {
					ID uint64 `json:"id"`
				} `json:"parameters"`
			} `json:"extensions"`
		} `json:"tls"`
		HTTP2 struct {
			AkamaiFingerprint string `json:"akamai_fingerprint"`
		} `json:"http2"`
		HTTP3 struct {
			Used0RTT          bool   `json:"used_0rtt"`
			StreamFingerprint string `json:"stream_fingerprint"`
			QUIC              struct {
				Initial struct {
					TokenLength int `json:"token_length"`
				} `json:"initial"`
				Packets []struct {
					Type   string `json:"type"`
					Frames []struct {
						Type string `json:"type"`
					} `json:"frames"`
				} `json:"packets"`
			} `json:"quic"`
		} `json:"http3"`
	}
	const (
		tlsA  = "b2bafdc69377086c3416be278fd21121"
		tlsB  = "fdf2c64009327d63a456cbab56a7bdde"
		tlsC  = "62b834de729e78a9f0ebd1dd099314a7"
		quicA = "f1ecb66b78b3599a8abf7a20242a6438"
		quicB = "7c79d5317616fef35af096ed65e2c86b"
		quicC = "2fc373b2d4c7cccc56acef72b06131b6"
		h2A   = "4:4194304;3:100|10485760|0|m,s,p,a"
		h2B   = "2:0;4:4194304;3:100|10485760|0|m,s,p,a"
		h2C   = "2:0;3:100;4:2097152;8:1;9:1|10420225|0|m,s,a,p"
		h2D   = "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p"
	)
	base := []uint64{0x04, 0x05, 0x06, 0x07, 0x09, 0x0e, 0x0f}
	tests := []struct {
		major, minor int
		peetPrint    string
		akamai       string
		h3PeetPrint  string
		params       []uint64
		control      string
		request      string // frames of the 1-RTT packet that carries the first request
		token        bool
		earlyData    bool
	}{
		{15, 6, tlsA, h2A, quicA, nil, "0|4,13|all", "STREAM", false, false},
		{16, 1, tlsA, h2A, quicA, nil, "0|4,13|all", "STREAM", false, false},
		{17, 0, tlsA, h2B, quicA, nil, "0|4|all", "STREAM", false, false},
		{18, 1, tlsA, h2C, quicA, nil, "0|4|all", "STREAM", false, false},
		{18, 3, tlsB, h2C, quicB, []uint64{0x08}, "0|4|all", "STREAM", true, false},
		{18, 4, tlsB, h2D, quicB, []uint64{0x08, 0xff080808}, "0|4|all", "STREAM;STREAM;ACK", true, false},
		{18, 5, tlsB, h2D, quicB, []uint64{0xff080808}, "0|4|all", "STREAM;STREAM;ACK", true, false},
		{26, 0, tlsC, h2D, quicC, []uint64{0xff080808}, "0|4|all", "STREAM;STREAM;ACK", true, true},
		{26, 4, tlsC, h2D, quicC, nil, "0|4|all", "STREAM;STREAM;ACK", true, true},
	}
	get := func(t *testing.T, c *tlsclient.Client, url string) fingerprint {
		res, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var fp fingerprint
		if err := json.NewDecoder(res.Body).Decode(&fp); err != nil {
			t.Fatal(err)
		}
		return fp
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%d.%d", tt.major, tt.minor), func(t *testing.T) {
			profile := profiles.Safari(tt.major, tt.minor)
			fp := get(t, tlsclient.New(profile), "https://tls.peet.ws/api/all")
			if fp.TLS.PeetPrintHash != tt.peetPrint {
				t.Errorf("Expected peetprint hash %s, got %s", tt.peetPrint, fp.TLS.PeetPrintHash)
			}
			if fp.HTTP2.AkamaiFingerprint != tt.akamai {
				t.Errorf("Expected akamai fingerprint %s, got %s", tt.akamai, fp.HTTP2.AkamaiFingerprint)
			}

			c := tlsclient.New(profile, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
				ForceHTTP3: true,
			}))
			for i := range 2 {
				fp := get(t, c, "https://tls3.peet.ws/api/all")
				c.CloseIdleConnections()

				resumed := i == 1
				if fp.HTTP3.Used0RTT != (resumed && tt.earlyData) {
					t.Errorf("connection %d: used 0-RTT: %v", i+1, fp.HTTP3.Used0RTT)
				}
				if token := fp.HTTP3.QUIC.Initial.TokenLength > 0; token != (resumed && tt.token) {
					t.Errorf("connection %d: sent a token: %v", i+1, token)
				}
				if fp.HTTP3.StreamFingerprint != tt.control {
					t.Errorf("connection %d: expected stream fingerprint %s, got %s", i+1, tt.control, fp.HTTP3.StreamFingerprint)
				}
				expected := append(slices.Clone(base), tt.params...)
				slices.Sort(expected)
				var params []uint64
				for _, ext := range fp.TLS.Extensions {
					for _, p := range ext.Parameters {
						params = append(params, p.ID)
					}
				}
				slices.Sort(params)
				if !slices.Equal(params, expected) {
					t.Errorf("connection %d: expected transport parameters %x, got %x", i+1, expected, params)
				}
				if resumed {
					continue
				}
				if fp.TLS.PeetPrintHash != tt.h3PeetPrint {
					t.Errorf("Expected peetprint hash %s, got %s", tt.h3PeetPrint, fp.TLS.PeetPrintHash)
				}
				var request string
				for _, p := range fp.HTTP3.QUIC.Packets {
					var types []string
					for _, f := range p.Frames {
						types = append(types, strings.TrimSuffix(f.Type, "_ECN"))
					}
					if p.Type == "1-RTT" && slices.Contains(types, "STREAM") {
						request = strings.Join(types, ";")
					}
				}
				if request != tt.request {
					t.Errorf("Expected the request in a packet with %s, got %s", tt.request, request)
				}
			}
		})
	}
}
