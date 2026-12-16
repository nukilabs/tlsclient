package profiles

import (
	"time"

	"github.com/nukilabs/http"
	"github.com/nukilabs/http/http2"
	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/http3"
	tls "github.com/nukilabs/utls"
)

type ClientProfile struct {
	ClientHelloSpec   func() *tls.ClientHelloSpec
	PseudoHeaderOrder []string
	H2                *H2ClientProfile
	H3                *H3ClientProfile
}

type H2ClientProfile struct {
	Settings        []http2.Setting
	ConnectionFlow  uint32
	Priorities      []http2.Priority
	FirstStreamID   uint32
	HeaderPriority  func(*http.Request) http2.PriorityParam
	InflowTimeout   time.Duration
	ReadIdleTimeout time.Duration
	PrefacePing     bool
}

type H3ClientProfile struct {
	ClientHelloSpec func() *tls.ClientHelloSpec

	PseudoHeaderOrder    []string
	Settings             []http3.Setting
	GreaseFrame          http3.GreaseFrame
	MaxPushID            uint64
	PriorityUpdates      http3.PriorityUpdates
	AnnounceQPACKStreams bool
	HuffmanIfShorter     bool

	StreamReceiveWindow        uint64
	ConnectionReceiveWindow    uint64
	MaxIncomingStreams         int64
	MaxIncomingUniStreams      int64
	MaxIdleTimeout             time.Duration
	PacketSize                 uint16
	StreamResetPartialDelivery bool
	AddressTokens              bool
	EarlyRequests              bool
	EarlyDataHeader            bool
	KnownServerParameters      func(rtt time.Duration) []quic.TransportParameter // added when the server was connected to before
	Fingerprint                *quic.Fingerprint
}
