package profiles

import (
	"github.com/nukilabs/http"
	"github.com/nukilabs/http/http2"
	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/http3"
	tls "github.com/nukilabs/utls"
)

func safaritransportparameterorder(params []quic.TransportParameter) {
	quic.AppleTransportParameterOrder(params[:len(params)-1])
}

func Safari(major, minor int) ClientProfile {
	switch major*100 + minor {
	case 1506:
		return Safari15_6
	case 1601:
		return Safari16_1
	case 1602:
		return Safari16_2
	case 1603:
		return Safari16_3
	case 1604:
		return Safari16_4
	case 1605:
		return Safari16_5
	case 1606:
		return Safari16_6
	case 1700:
		return Safari17_0
	case 1701:
		return Safari17_1
	case 1702:
		return Safari17_2
	case 1703:
		return Safari17_3
	case 1704:
		return Safari17_4
	case 1705:
		return Safari17_5
	case 1706:
		return Safari17_6
	case 1800:
		return Safari18_0
	case 1801:
		return Safari18_1
	case 1802:
		return Safari18_2
	case 1803:
		return Safari18_3
	case 1804:
		return Safari18_4
	case 1805:
		return Safari18_5
	case 1806:
		return Safari18_6
	case 2600:
		return Safari26_0
	case 2601:
		return Safari26_1
	case 2602:
		return Safari26_2
	case 2603:
		return Safari26_3
	case 2604:
		return Safari26_4
	case 2605:
		return Safari26_5
	case 2606:
		return Safari26_6
	case 2607:
		return Safari26_7
	default:
		return Safari26_4
	}
}

var Safari15_6 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			CipherSuites: []uint16{
				tls.GREASE_PLACEHOLDER,
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.FAKE_TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.UtlsGREASEExtension{},
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.GREASE_PLACEHOLDER,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.PSSWithSHA256,
					tls.PKCS1WithSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithSHA1,
					tls.PSSWithSHA384,
					tls.PSSWithSHA384,
					tls.PKCS1WithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA512,
					tls.PKCS1WithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
					{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
					{Group: tls.X25519},
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.VersionTLS13,
					tls.VersionTLS12,
					tls.VersionTLS11,
					tls.VersionTLS10,
				}},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
				}},
				&tls.UtlsGREASEExtension{},
				&tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle},
			},
		}
	},
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingInitialWindowSize, Val: 4194304},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
		},
		ConnectionFlow: 10485760,
		HeaderPriority: func(r *http.Request) http2.PriorityParam {
			return http2.PriorityParam{Weight: 254}
		},
	},
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
					tls.TLS_CHACHA20_POLY1305_SHA256,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: []tls.TLSExtension{
					&tls.UtlsGREASEExtension{},
					&tls.SNIExtension{},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.GREASE_PLACEHOLDER,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.PSSWithSHA256,
						tls.PKCS1WithSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA384,
						tls.PSSWithSHA384,
						tls.PKCS1WithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.SCTExtension{},
					&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
						{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
						{Group: tls.X25519},
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.GREASE_PLACEHOLDER,
						tls.VersionTLS13,
					}},
					&tls.QUICTransportParametersExtension{},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
					}},
					&tls.UtlsGREASEExtension{},
				},
			}
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 16383},
			{ID: http3.SettingQpackBlockedStreams, Val: 100},
			{ID: http3.SettingGrease, Val: 0},
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		MaxPushID:               99,
		StreamReceiveWindow:     128 << 10,
		ConnectionReceiveWindow: 1 << 20,
		MaxIncomingUniStreams:   103,
		PacketSize:              1200,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
			},
			TransportParameterOrder: quic.AppleTransportParameterOrder,
			Behavior:                quic.AppleBehaviorV1,
		},
	},
	PseudoHeaderOrder: []string{
		":method",
		":scheme",
		":path",
		":authority",
	},
}

var Safari16_1 = ClientProfile{
	ClientHelloSpec: Safari15_6.ClientHelloSpec,
	H2:              Safari15_6.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec:         Safari15_6.H3.ClientHelloSpec,
		Settings:                Safari15_6.H3.Settings,
		PseudoHeaderOrder:       Safari15_6.H3.PseudoHeaderOrder,
		MaxPushID:               99,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingUniStreams:   103,
		PacketSize:              1200,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
			},
			TransportParameterOrder: quic.AppleTransportParameterOrder,
			Behavior:                quic.AppleBehaviorV1,
		},
	},
	PseudoHeaderOrder: Safari15_6.PseudoHeaderOrder,
}

var Safari16_2 = Safari16_1

var Safari16_3 = Safari16_1

var Safari16_4 = Safari16_1

var Safari16_5 = Safari16_1

var Safari16_6 = Safari16_1

var Safari17_0 = ClientProfile{
	ClientHelloSpec: Safari15_6.ClientHelloSpec,
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingInitialWindowSize, Val: 4194304},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
		},
		ConnectionFlow: 10485760,
		HeaderPriority: func(r *http.Request) http2.PriorityParam {
			return http2.PriorityParam{Weight: 254}
		},
	},
	H3: &H3ClientProfile{
		ClientHelloSpec:         Safari15_6.H3.ClientHelloSpec,
		Settings:                Safari15_6.H3.Settings,
		PseudoHeaderOrder:       Safari15_6.H3.PseudoHeaderOrder,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingUniStreams:   103,
		PacketSize:              1200,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
			},
			TransportParameterOrder: quic.AppleTransportParameterOrder,
			Behavior:                quic.AppleBehaviorV1,
		},
	},
	PseudoHeaderOrder: Safari15_6.PseudoHeaderOrder,
}

var Safari17_1 = Safari17_0

var Safari17_2 = Safari17_0

var Safari17_3 = Safari17_0

var Safari17_4 = Safari17_0

var Safari17_5 = Safari17_0

var Safari17_6 = Safari17_0

var Safari18_0 = Safari17_0

var Safari18_1 = ClientProfile{
	ClientHelloSpec: Safari15_6.ClientHelloSpec,
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
			{ID: http2.SettingInitialWindowSize, Val: 2097152},
			{ID: http2.SettingEnableConnectProtocol, Val: 1},
			{ID: http2.SettingNoRFC7540Priorities, Val: 1},
		},
		ConnectionFlow: 10420225,
		HeaderPriority: func(r *http.Request) http2.PriorityParam {
			return http2.PriorityParam{Weight: 255}
		},
	},
	H3:                Safari17_0.H3,
	PseudoHeaderOrder: Safari15_6.H3.PseudoHeaderOrder,
}

var Safari18_2 = Safari18_1

var Safari18_3 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			CipherSuites: []uint16{
				tls.GREASE_PLACEHOLDER,
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.FAKE_TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.UtlsGREASEExtension{},
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.GREASE_PLACEHOLDER,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.PSSWithSHA256,
					tls.PKCS1WithSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.PSSWithSHA384,
					tls.PSSWithSHA384,
					tls.PKCS1WithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA512,
					tls.PKCS1WithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
					{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
					{Group: tls.X25519},
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.VersionTLS13,
					tls.VersionTLS12,
					tls.VersionTLS11,
					tls.VersionTLS10,
				}},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
				}},
				&tls.UtlsGREASEExtension{},
				&tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle},
			},
		}
	},
	H2: Safari18_1.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
					tls.TLS_CHACHA20_POLY1305_SHA256,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: []tls.TLSExtension{
					&tls.UtlsGREASEExtension{},
					&tls.SNIExtension{},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.GREASE_PLACEHOLDER,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.PSSWithSHA256,
						tls.PKCS1WithSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.PSSWithSHA384,
						tls.PSSWithSHA384,
						tls.PKCS1WithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.SCTExtension{},
					&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
						{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
						{Group: tls.X25519},
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.GREASE_PLACEHOLDER,
						tls.VersionTLS13,
					}},
					&tls.QUICTransportParametersExtension{},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
					}},
					&tls.UtlsGREASEExtension{},
				},
			}
		},
		Settings:                Safari15_6.H3.Settings,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingStreams:      8,
		MaxIncomingUniStreams:   8,
		PacketSize:              1200,
		AddressTokens:           true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
			},
			TransportParameterOrder: quic.AppleTransportParameterOrder,
			Behavior:                quic.AppleBehaviorV2,
		},
	},
	PseudoHeaderOrder: Safari18_1.PseudoHeaderOrder,
}

var Safari18_4 = ClientProfile{
	ClientHelloSpec: Safari18_3.ClientHelloSpec,
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
			{ID: http2.SettingInitialWindowSize, Val: 2097152},
			{ID: http2.SettingNoRFC7540Priorities, Val: 1},
		},
		ConnectionFlow: 10420225,
		HeaderPriority: func(r *http.Request) http2.PriorityParam {
			return http2.PriorityParam{Weight: 255}
		},
	},
	H3: &H3ClientProfile{
		ClientHelloSpec:         Safari18_3.H3.ClientHelloSpec,
		Settings:                Safari15_6.H3.Settings,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingStreams:      8,
		MaxIncomingUniStreams:   8,
		PacketSize:              1200,
		AddressTokens:           true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVarint{ID: 0xff080808, Value: 4},
			},
			TransportParameterOrder: safaritransportparameterorder,
			Behavior:                quic.AppleBehaviorV3,
		},
	},
	PseudoHeaderOrder: Safari18_1.PseudoHeaderOrder,
}

var Safari18_5 = ClientProfile{
	ClientHelloSpec: Safari18_3.ClientHelloSpec,
	H2:              Safari18_4.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec:         Safari18_3.H3.ClientHelloSpec,
		Settings:                Safari15_6.H3.Settings,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingUniStreams:   8,
		PacketSize:              1200,
		AddressTokens:           true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVarint{ID: 0xff080808, Value: 4},
			},
			TransportParameterOrder: safaritransportparameterorder,
			Behavior:                quic.AppleBehaviorV3,
		},
	},
	PseudoHeaderOrder: Safari18_1.PseudoHeaderOrder,
}

var Safari18_6 = Safari18_5

var Safari26_0 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			CipherSuites: []uint16{
				tls.GREASE_PLACEHOLDER,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.FAKE_TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
				tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.UtlsGREASEExtension{},
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.GREASE_PLACEHOLDER,
					tls.X25519MLKEM768,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.PSSWithSHA256,
					tls.PKCS1WithSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.PSSWithSHA384,
					tls.PSSWithSHA384,
					tls.PKCS1WithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA512,
					tls.PKCS1WithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
					{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
					{Group: tls.X25519MLKEM768},
					{Group: tls.X25519},
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.VersionTLS13,
					tls.VersionTLS12,
				}},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
				}},
				&tls.UtlsGREASEExtension{},
			},
		}
	},
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingMaxConcurrentStreams, Val: 100},
			{ID: http2.SettingInitialWindowSize, Val: 2097152},
			{ID: http2.SettingNoRFC7540Priorities, Val: 1},
		},
		ConnectionFlow: 10420225,
	},
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.GREASE_PLACEHOLDER,
					tls.TLS_AES_256_GCM_SHA384,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_128_GCM_SHA256,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: []tls.TLSExtension{
					&tls.UtlsGREASEExtension{},
					&tls.SNIExtension{},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.GREASE_PLACEHOLDER,
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.PSSWithSHA256,
						tls.PKCS1WithSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.PSSWithSHA384,
						tls.PSSWithSHA384,
						tls.PKCS1WithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.SCTExtension{},
					&tls.KeyShareExtension{KeyShares: []tls.KeyShare{
						{Group: tls.CurveID(tls.GREASE_PLACEHOLDER), Data: []byte{0}},
						{Group: tls.X25519MLKEM768},
						{Group: tls.X25519},
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.EarlyDataExtension{},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.GREASE_PLACEHOLDER,
						tls.VersionTLS13,
					}},
					&tls.QUICTransportParametersExtension{},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
					}},
					&tls.UtlsGREASEExtension{},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				},
			}
		},
		Settings:                Safari15_6.H3.Settings,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingUniStreams:   8,
		PacketSize:              1200,
		AddressTokens:           true,
		EarlyRequests:           true,
		EarlyDataHeader:         true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVarint{ID: 0xff080808, Value: 7},
			},
			TransportParameterOrder: safaritransportparameterorder,
			Behavior:                quic.AppleBehaviorV3,
		},
	},
	PseudoHeaderOrder: Safari18_1.PseudoHeaderOrder,
}

var Safari26_1 = Safari26_0

var Safari26_2 = Safari26_0

var Safari26_3 = Safari26_0

var Safari26_4 = ClientProfile{
	ClientHelloSpec: Safari26_0.ClientHelloSpec,
	H2:              Safari26_0.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec:         Safari26_0.H3.ClientHelloSpec,
		Settings:                Safari15_6.H3.Settings,
		StreamReceiveWindow:     2 << 20,
		ConnectionReceiveWindow: 16 << 20,
		MaxIncomingUniStreams:   8,
		PacketSize:              1200,
		AddressTokens:           true,
		EarlyRequests:           true,
		EarlyDataHeader:         true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
			FirstPacketNumber:             quic.AppleFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterInitialMaxStreamDataBidiRemote,
				quic.TransportParameterInitialMaxStreamDataUni,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0e, Value: 64},
				quic.TransportParameterInitialSourceConnectionID,
			},
			TransportParameterOrder: quic.AppleTransportParameterOrder,
			Behavior:                quic.AppleBehaviorV3,
		},
	},
	PseudoHeaderOrder: Safari18_1.PseudoHeaderOrder,
}

var Safari26_5 = Safari26_4

var Safari26_6 = Safari26_4

var Safari26_7 = Safari26_4
