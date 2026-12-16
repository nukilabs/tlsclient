package tests

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nukilabs/http"
	"github.com/nukilabs/masque-go"
	"github.com/nukilabs/quic-go/http3"
	"github.com/nukilabs/socks"
	"github.com/nukilabs/tlsclient"
	"github.com/nukilabs/tlsclient/profiles"
	tls "github.com/nukilabs/utls"
	"github.com/yosida95/uritemplate/v3"
)

func verify(t *testing.T, data H3ImpersonateData) {
	if len(data.HTTP3.Settings) != 5 {
		t.Errorf("Expected 5 settings, got %d", len(data.HTTP3.Settings))
	}
	var settings []string
	for _, setting := range data.HTTP3.Settings {
		if setting.Name == "GREASE" {
			settings = append(settings, "GREASE")
		} else {
			settings = append(settings, strconv.Itoa(setting.ID)+":"+strconv.Itoa(setting.Value))
		}
	}

	if len(data.HTTP3.HeaderOrder) < 4 {
		t.Fatalf("Expected at least 4 header order, got %d", len(data.HTTP3.HeaderOrder))
	}
	headerOrder := data.HTTP3.HeaderOrder[:4]
	if strings.Join(settings, ";") != "1:65536;6:262144;7:100;51:1;GREASE" {
		t.Errorf("Expected settings %s, got %s", "1:65536;6:262144;7:100;51:1;GREASE", strings.Join(settings, ";"))
	}
	if strings.Join(headerOrder, ";") != ":method;:authority;:scheme;:path" {
		t.Errorf("Expected header order %s, got %s", ":method;:authority;:scheme;:path", strings.Join(headerOrder, ";"))
	}
}

func TestHTTP3(t *testing.T) {
	c := tlsclient.New(profiles.Chrome138)
	c.Get("https://http3.is/")

	res, err := c.Get("https://http3.is/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.Proto != "HTTP/3.0" {
		t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
	}

	res2, err := c.Get("https://http3.is/")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()

	if res2.Proto != "HTTP/3.0" {
		t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
	}
}

func TestH3SettingsOrder(t *testing.T) {
	c := tlsclient.New(profiles.Chrome138, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
		ForceHTTP3: true,
	}))
	res, err := c.Get("https://fp.impersonate.pro/api/http3")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.Proto != "HTTP/3.0" {
		t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
	}

	var data H3ImpersonateData
	if err = json.NewDecoder(res.Body).Decode(&data); err != nil {
		t.Fatal(err)
	}
	verify(t, data)
}

func TestH3SocksProxy(t *testing.T) {
	server := socks.NewServer()
	server.Authentication = socks.UserPass("user", "password")

	go server.ListenAndServe("tcp", ":1080")

	c := tlsclient.New(profiles.Chrome152, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
		ForceHTTP3: true,
	}))
	c.SetProxy(&url.URL{Scheme: "socks5h", Host: "localhost:1080", User: url.UserPassword("user", "password")})

	res, err := c.Get("https://fp.impersonate.pro/api/http3")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.Proto != "HTTP/3.0" {
		t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
	}

	var data H3ImpersonateData
	if err := json.NewDecoder(res.Body).Decode(&data); err != nil {
		t.Fatal(err)
	}
	verify(t, data)
}

func TestH3HttpProxy(t *testing.T) {
	template := uritemplate.MustNew("https://localhost:4443/masque?h={target_host}&p={target_port}")
	proxyURL, err := url.Parse("https://user:password@localhost:4443/masque?h={target_host}&p={target_port}")
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	server := http3.Server{
		Addr:            ":4443",
		TLSConfig:       http3.ConfigureTLSConfig(tlsConf),
		EnableDatagrams: true,
		Handler:         mux,
	}

	var proxy masque.Proxy
	mux.HandleFunc("/masque", func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Proxy-Authorization")
		if authHeader != "Basic dXNlcjpwYXNzd29yZA==" { // user:password
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		req, err := masque.ParseProxyRequest(r, template)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proxy.Proxy(w, req)
	})
	go server.ListenAndServe()

	c := tlsclient.New(profiles.Chrome138,
		tlsclient.WithTLSConfig(&tls.Config{RootCAs: certPool}),
		tlsclient.WithTransportOptions(tlsclient.TransportOptions{ForceHTTP3: true}),
	)
	c.SetProxy(proxyURL)

	c.Get("https://fp.impersonate.pro/api/http3")
	req, err := http.NewRequest(http.MethodGet, "https://fp.impersonate.pro/api/http3", nil)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	if res.Proto != "HTTP/3.0" {
		t.Fatalf("Expected HTTP/3.0, got %s", res.Proto)
	}

	var data H3ImpersonateData
	if err := json.NewDecoder(res.Body).Decode(&data); err != nil {
		t.Fatal(err)
	}
	verify(t, data)
}

func TestChromeH3Fingerprint(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			JA4           string `json:"ja4"`
			PeetPrintHash string `json:"peetprint_hash"`
		} `json:"tls"`
		HTTP3 struct {
			StreamFingerprint string `json:"stream_fingerprint"`
			QUIC              struct {
				Fingerprint string `json:"fingerprint"`
			} `json:"quic"`
			ControlStream []struct {
				Type     string `json:"type"`
				Priority string `json:"priority"`
			} `json:"control_stream"`
		} `json:"http3"`
	}

	const (
		ja4               = "q13d312_55b375c5d22e_178839b6cec1"
		peetPrintHash     = "86a52089078b32134b8713beb544f90b"
		quicFingerprint   = "v1|8,0|1|1250|CRYPTO,PADDING,PING|shared"
		streamFingerprint = "0|4,GREASE,984832|if_shorter"
	)

	var fp fingerprint
	for range 5 {
		c := tlsclient.New(profiles.Chrome154, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
			ForceHTTP3: true,
		}))
		req, err := http.NewRequest(http.MethodGet, "https://tls3.peet.ws/api/all", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = http.Header{
			"priority":          {"u=0, i"},
			"sec-ch-ua-mobile":  {"?0"},
			http.HeaderOrderKey: {"sec-ch-ua-mobile", "priority"},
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
		if fp.HTTP3.StreamFingerprint == streamFingerprint {
			break
		}
	}

	if fp.TLS.JA4 != ja4 {
		t.Errorf("Expected ja4 %s, got %s", ja4, fp.TLS.JA4)
	}
	if fp.TLS.PeetPrintHash != peetPrintHash {
		t.Errorf("Expected peetprint hash %s, got %s", peetPrintHash, fp.TLS.PeetPrintHash)
	}
	if fp.HTTP3.QUIC.Fingerprint != quicFingerprint {
		t.Errorf("Expected quic fingerprint %s, got %s", quicFingerprint, fp.HTTP3.QUIC.Fingerprint)
	}
	if fp.HTTP3.StreamFingerprint != streamFingerprint {
		t.Errorf("Expected stream fingerprint %s, got %s", streamFingerprint, fp.HTTP3.StreamFingerprint)
	}
	var types []string
	for _, f := range fp.HTTP3.ControlStream {
		types = append(types, f.Type)
		if f.Type == "PRIORITY_UPDATE" && f.Priority != "u=0, i" {
			t.Errorf("Expected priority %q, got %q", "u=0, i", f.Priority)
		}
	}
	if strings.Join(types, ";") != "SETTINGS;GREASE;PRIORITY_UPDATE" {
		t.Errorf("Expected control stream frames %s, got %s", "SETTINGS;GREASE;PRIORITY_UPDATE", strings.Join(types, ";"))
	}
}

func TestChromeH3Versions(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			PeetPrintHash string `json:"peetprint_hash"`
			Extensions    []struct {
				Name       string `json:"name"`
				Parameters []struct {
					ID uint64 `json:"id"`
				} `json:"parameters"`
			} `json:"extensions"`
		} `json:"tls"`
		HTTP3 struct {
			Used0RTT          bool   `json:"used_0rtt"`
			AkamaiFingerprint string `json:"akamai_fingerprint"`
			QUIC              struct {
				Initial struct {
					Packets int `json:"packets"`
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
		x25519   = "c6404331f3bf3301570647ebfdc18d44"
		kyber    = "2cb882c84132640c0a99572407011041"
		mlkem    = "540566b5747a4ec73f520d35c6fe519d"
		alps     = "04b8c244e97f65cf6c3a5929db4a5ffe"
		anchors  = "86a52089078b32134b8713beb544f90b"
		draftVI  = 0xff73db
		version  = 0x4752
		options  = 0x3128
		knownRTT = 0x3127
	)
	base := []uint64{0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x20}
	tests := []struct {
		major     int
		peetPrint string
		params    []uint64
		packets   int
		plain     bool // the first Initial packet is not chaos protected
	}{
		{120, x25519, []uint64{version, draftVI}, 1, false},
		{124, kyber, []uint64{version, draftVI}, 2, true},
		{131, mlkem, []uint64{version, draftVI}, 2, true},
		{133, alps, []uint64{version, draftVI}, 2, false},
		{134, alps, []uint64{0x11, version}, 2, false},
		{146, alps, []uint64{0x11}, 2, false},
		{149, alps, []uint64{0x11, options}, 2, false},
		{152, anchors, []uint64{0x11, options}, 2, false},
		{159, anchors, []uint64{0x11, options}, 2, false},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.major), func(t *testing.T) {
			c := tlsclient.New(profiles.Chrome(tt.major), tlsclient.WithTransportOptions(tlsclient.TransportOptions{
				ForceHTTP3: true,
			}))
			for i := range 2 {
				res, err := c.Get("https://tls3.peet.ws/api/all")
				if err != nil {
					t.Fatal(err)
				}
				var fp fingerprint
				err = json.NewDecoder(res.Body).Decode(&fp)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				c.CloseIdleConnections()

				resumed := i == 1
				if fp.HTTP3.Used0RTT != resumed {
					t.Errorf("connection %d: used 0-RTT: %v", i+1, fp.HTTP3.Used0RTT)
				}
				if !resumed && fp.TLS.PeetPrintHash != tt.peetPrint {
					t.Errorf("Expected peetprint hash %s, got %s", tt.peetPrint, fp.TLS.PeetPrintHash)
				}
				expected := append(slices.Clone(base), tt.params...)
				if resumed {
					expected = append(expected, knownRTT)
				}
				slices.Sort(expected)
				var params []uint64
				for _, ext := range fp.TLS.Extensions {
					for _, p := range ext.Parameters {
						if p.ID < 1<<24 {
							params = append(params, p.ID)
						}
					}
				}
				slices.Sort(params)
				if !slices.Equal(params, expected) {
					t.Errorf("connection %d: expected transport parameters %x, got %x", i+1, expected, params)
				}
				if !strings.HasPrefix(fp.HTTP3.AkamaiFingerprint, "1:65536;6:262144;7:100;51:1;") {
					t.Errorf("Unexpected akamai fingerprint %s", fp.HTTP3.AkamaiFingerprint)
				}
				if resumed {
					continue
				}
				if fp.HTTP3.QUIC.Initial.Packets != tt.packets {
					t.Errorf("Expected a ClientHello of %d packets, got %d", tt.packets, fp.HTTP3.QUIC.Initial.Packets)
				}
				if len(fp.HTTP3.QUIC.Packets) == 0 {
					t.Fatal("no packets")
				}
				if frames := fp.HTTP3.QUIC.Packets[0].Frames; (len(frames) == 1) != tt.plain {
					t.Errorf("Expected plain first packet: %v, got %d frames", tt.plain, len(frames))
				}
			}
		})
	}
}
