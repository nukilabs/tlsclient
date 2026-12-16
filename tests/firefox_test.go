package tests

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/nukilabs/http"
	"github.com/nukilabs/tlsclient"
	"github.com/nukilabs/tlsclient/profiles"
)

const (
	firefox162JA3Hash       = "9d42e90b0225e779f03141ddcd699df2"
	firefox162JA4           = "t13d1517h2_8daaf6152771_3cbfd9057e0d"
	firefox162PeetPrintHash = "a4bbbc7e3adf3db97d276fd0adb1efc4"
	firefox162AkamaiHash    = "6ea73faa8fc5aac76bded7bd238f6433"

	firefox162H3JA4               = "q13d315_55b375c5d22e_dc5437974b47"
	firefox162H3StreamFingerprint = "0,2,3|4,GREASE,984832|all"
)

var firefox162QUICFingerprint = regexp.MustCompile(`^v1\|([89]|1\d|20),3\|\d+\|1252\|CRYPTO\|separate$`)

func firefoxRequest(t *testing.T, url string, h3 bool) *http.Request {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = http.Header{
		"user-agent":                {"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"},
		"accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"accept-language":           {"en-US,en;q=0.9"},
		"accept-encoding":           {"gzip, deflate, br, zstd"},
		"upgrade-insecure-requests": {"1"},
		"sec-fetch-dest":            {"document"},
		"sec-fetch-mode":            {"navigate"},
		"sec-fetch-site":            {"none"},
		"sec-fetch-user":            {"?1"},
		"priority":                  {"u=0, i"},
	}
	order := []string{
		"user-agent", "accept", "accept-language", "accept-encoding", "upgrade-insecure-requests",
		"sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "priority",
	}
	if !h3 {
		req.Header["te"] = []string{"trailers"}
		order = append(order, "te")
	}
	req.Header[http.HeaderOrderKey] = order
	return req
}

func TestFirefox162(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			JA3Hash       string `json:"ja3_hash"`
			JA4           string `json:"ja4"`
			PeetPrintHash string `json:"peetprint_hash"`
		} `json:"tls"`
		HTTP2 struct {
			AkamaiHash string `json:"akamai_fingerprint_hash"`
			SentFrames []struct {
				Type     string `json:"frame_type"`
				StreamID uint32 `json:"stream_id"`
				Priority *struct {
					Weight    int `json:"weight"`
					DependsOn int `json:"depends_on"`
					Exclusive int `json:"exclusive"`
				} `json:"priority"`
			} `json:"sent_frames"`
		} `json:"http2"`
	}

	c := tlsclient.New(profiles.Firefox162, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
		DisableHTTP3: true,
	}))
	res, err := c.Do(firefoxRequest(t, "https://tls.peet.ws/api/all", false))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Proto != "HTTP/2.0" {
		t.Fatalf("Expected HTTP/2.0, got %s", res.Proto)
	}
	var fp fingerprint
	if err := json.NewDecoder(res.Body).Decode(&fp); err != nil {
		t.Fatal(err)
	}

	if fp.TLS.JA3Hash != firefox162JA3Hash {
		t.Errorf("Expected ja3 hash %s, got %s", firefox162JA3Hash, fp.TLS.JA3Hash)
	}
	if fp.TLS.JA4 != firefox162JA4 {
		t.Errorf("Expected ja4 %s, got %s", firefox162JA4, fp.TLS.JA4)
	}
	if fp.TLS.PeetPrintHash != firefox162PeetPrintHash {
		t.Errorf("Expected peetprint hash %s, got %s", firefox162PeetPrintHash, fp.TLS.PeetPrintHash)
	}
	if fp.HTTP2.AkamaiHash != firefox162AkamaiHash {
		t.Errorf("Expected akamai hash %s, got %s", firefox162AkamaiHash, fp.HTTP2.AkamaiHash)
	}
	var types []string
	for _, f := range fp.HTTP2.SentFrames {
		types = append(types, f.Type)
		if f.Type != "HEADERS" {
			continue
		}
		if f.StreamID != 3 {
			t.Errorf("Expected the request on stream 3, got %d", f.StreamID)
		}
		if f.Priority == nil {
			t.Error("Expected the HEADERS frame to carry a priority")
		} else if f.Priority.Weight != 42 || f.Priority.DependsOn != 0 || f.Priority.Exclusive != 0 {
			t.Errorf("Expected priority weight 42 on stream 0, got %+v", *f.Priority)
		}
	}
	if strings.Join(types, ";") != "SETTINGS;WINDOW_UPDATE;HEADERS" {
		t.Errorf("Expected frames %s, got %s", "SETTINGS;WINDOW_UPDATE;HEADERS", strings.Join(types, ";"))
	}
}

func TestFirefoxH3Fingerprint(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			JA4 string `json:"ja4"`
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

	var fp fingerprint
	for range 5 {
		c := tlsclient.New(profiles.Firefox162, tlsclient.WithTransportOptions(tlsclient.TransportOptions{
			ForceHTTP3: true,
		}))
		res, err := c.Do(firefoxRequest(t, "https://tls3.peet.ws/api/all", true))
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
		if fp.HTTP3.StreamFingerprint == firefox162H3StreamFingerprint {
			break
		}
	}

	if fp.TLS.JA4 != firefox162H3JA4 {
		t.Errorf("Expected ja4 %s, got %s", firefox162H3JA4, fp.TLS.JA4)
	}
	if !firefox162QUICFingerprint.MatchString(fp.HTTP3.QUIC.Fingerprint) {
		t.Errorf("Expected quic fingerprint %s, got %s", firefox162QUICFingerprint, fp.HTTP3.QUIC.Fingerprint)
	}
	if fp.HTTP3.StreamFingerprint != firefox162H3StreamFingerprint {
		t.Errorf("Expected stream fingerprint %s, got %s", firefox162H3StreamFingerprint, fp.HTTP3.StreamFingerprint)
	}
	var types []string
	for _, f := range fp.HTTP3.ControlStream {
		types = append(types, f.Type)
		if f.Type == "PRIORITY_UPDATE" && f.Priority != "u=0,i" {
			t.Errorf("Expected priority %q, got %q", "u=0,i", f.Priority)
		}
	}
	if strings.Join(types, ";") != "SETTINGS;GREASE;PRIORITY_UPDATE" {
		t.Errorf("Expected control stream frames %s, got %s", "SETTINGS;GREASE;PRIORITY_UPDATE", strings.Join(types, ";"))
	}
}

func TestFirefoxVersions(t *testing.T) {
	type fingerprint struct {
		TLS struct {
			JA4           string `json:"ja4"`
			PeetPrintHash string `json:"peetprint_hash"`
			Extensions    []struct {
				Parameters []struct {
					ID uint64 `json:"id"`
				} `json:"parameters"`
			} `json:"extensions"`
		} `json:"tls"`
		HTTP2 struct {
			AkamaiFingerprintHash string `json:"akamai_fingerprint_hash"`
		} `json:"http2"`
		HTTP3 struct {
			Used0RTT          bool   `json:"used_0rtt"`
			StreamFingerprint string `json:"stream_fingerprint"`
			QUIC              struct {
				Packets []struct {
					Type   string `json:"type"`
					Frames []struct {
						Type     string `json:"type"`
						StreamID *int   `json:"stream_id"`
					} `json:"frames"`
				} `json:"packets"`
			} `json:"quic"`
		} `json:"http3"`
	}
	const (
		tcp145 = "89d896629b8a1b4a0eb4f6ce2a9b4f8a"
		tcp151 = "fd4547ee"
		tcp154 = "252fdf30"
		h3     = "q13d315_55b375c5d22e_dc5437974b47"
		mldsa  = "q13d315_55b375c5d22e_bb76f32061e3"
	)
	tests := []struct {
		major        int
		ja4          string
		peetPrint    string
		h3JA4        string
		resetAt      bool // reset_stream_at transport parameter
		earlyRequest bool // the request of a resumed connection is sent as early data
	}{
		{145, "t13d1717h2_5b57614c22b0_3cbfd9057e0d", "89d89662", h3, false, true},
		{147, "t13d1717h2_5b57614c22b0_3cbfd9057e0d", "89d89662", h3, false, true},
		{151, "t13d1617h2_86a278354501_3cbfd9057e0d", "fd4547ee", h3, false, true},
		{154, "t13d1517h2_8daaf6152771_3cbfd9057e0d", "252fdf30", h3, false, true},
		{155, "t13d1517h2_8daaf6152771_3cbfd9057e0d", "252fdf30", h3, true, false},
		{156, "t13d1517h2_8daaf6152771_3cbfd9057e0d", "a4bbbc7e", mldsa, true, true},
		{157, "t13d1517h2_8daaf6152771_3cbfd9057e0d", "a4bbbc7e", h3, true, false},
		{162, "t13d1517h2_8daaf6152771_3cbfd9057e0d", "a4bbbc7e", h3, true, false},
	}
	get := func(t *testing.T, c *tlsclient.Client, url string, h3 bool) fingerprint {
		res, err := c.Do(firefoxRequest(t, url, h3))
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
		t.Run(strconv.Itoa(tt.major), func(t *testing.T) {
			fp := get(t, tlsclient.New(profiles.Firefox(tt.major)), "https://tls.peet.ws/api/all", false)
			if fp.TLS.JA4 != tt.ja4 {
				t.Errorf("Expected ja4 %s, got %s", tt.ja4, fp.TLS.JA4)
			}
			if !strings.HasPrefix(fp.TLS.PeetPrintHash, tt.peetPrint) {
				t.Errorf("Expected peetprint hash %s, got %s", tt.peetPrint, fp.TLS.PeetPrintHash)
			}
			if fp.HTTP2.AkamaiFingerprintHash != firefox162AkamaiHash {
				t.Errorf("Expected akamai hash %s, got %s", firefox162AkamaiHash, fp.HTTP2.AkamaiFingerprintHash)
			}

			c := tlsclient.New(profiles.Firefox(tt.major), tlsclient.WithTransportOptions(tlsclient.TransportOptions{
				ForceHTTP3: true,
			}))
			for i := range 2 {
				fp := get(t, c, "https://tls3.peet.ws/api/all", true)
				c.CloseIdleConnections()

				resumed := i == 1
				if fp.HTTP3.Used0RTT != resumed {
					t.Errorf("connection %d: used 0-RTT: %v", i+1, fp.HTTP3.Used0RTT)
				}
				if !resumed && fp.TLS.JA4 != tt.h3JA4 {
					t.Errorf("connection %d: expected ja4 %s, got %s", i+1, tt.h3JA4, fp.TLS.JA4)
				}
				var resetAt bool
				for _, ext := range fp.TLS.Extensions {
					for _, p := range ext.Parameters {
						resetAt = resetAt || p.ID == 0x1d
					}
				}
				if resetAt != tt.resetAt {
					t.Errorf("connection %d: reset_stream_at: %v", i+1, resetAt)
				}
				var earlyRequest bool
				for _, p := range fp.HTTP3.QUIC.Packets {
					for _, f := range p.Frames {
						earlyRequest = earlyRequest || p.Type == "0-RTT" && f.StreamID != nil && *f.StreamID == 0
					}
				}
				if earlyRequest != (resumed && tt.earlyRequest) {
					t.Errorf("connection %d: request sent as early data: %v", i+1, earlyRequest)
				}
			}
		})
	}
}
