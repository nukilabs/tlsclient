package profiles

import (
	"time"

	"github.com/nukilabs/http"
	"github.com/nukilabs/http/http2"
	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/http3"
	tls "github.com/nukilabs/utls"
	"github.com/nukilabs/utls/dicttls"
)

var neqoearly = func() quic.Behavior {
	b := quic.NeqoBehavior
	b.EarlyRequestFirst = true
	return b
}()

func Firefox(major int) ClientProfile {
	switch major {
	case 145:
		return Firefox145
	case 146:
		return Firefox146
	case 147:
		return Firefox147
	case 148:
		return Firefox148
	case 149:
		return Firefox149
	case 150:
		return Firefox150
	case 151:
		return Firefox151
	case 152:
		return Firefox152
	case 153:
		return Firefox153
	case 154:
		return Firefox154
	case 155:
		return Firefox155
	case 156:
		return Firefox156
	case 157:
		return Firefox157
	case 158:
		return Firefox158
	case 159:
		return Firefox159
	case 160:
		return Firefox160
	case 161:
		return Firefox161
	default:
		return Firefox162
	}
}

var Firefox145 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			TLSVersMin: tls.VersionTLS12,
			TLSVersMax: tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
					tls.FakeCurveFFDHE2048,
					tls.FakeCurveFFDHE3072,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.SessionTicketExtension{},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.ECDSAWithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: append(
					tls.ReuseHybridAndClassicalKeyShares(
						tls.KeyShare{Group: tls.X25519MLKEM768},
						tls.KeyShare{Group: tls.X25519},
					),
					tls.KeyShare{Group: tls.CurveP256},
				)},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.VersionTLS13,
					tls.VersionTLS12,
				}},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.PSSWithSHA256,
					tls.PSSWithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA256,
					tls.PKCS1WithSHA384,
					tls.PKCS1WithSHA512,
					tls.ECDSAWithSHA1,
					tls.PKCS1WithSHA1,
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
					tls.CertCompressionBrotli,
					tls.CertCompressionZstd,
				}},
				&tls.GREASEEncryptedClientHelloExtension{
					CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
					},
					CandidatePayloadLens: []uint16{224},
				},
			},
		}
	},
	H2: &H2ClientProfile{
		Settings: []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 65536},
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingInitialWindowSize, Val: 131072},
			{ID: http2.SettingMaxFrameSize, Val: 16384},
		},
		ConnectionFlow: 12517377,
		FirstStreamID:  3,
		HeaderPriority: func(r *http.Request) http2.PriorityParam {
			return http2.PriorityParam{
				StreamDep: 0,
				Exclusive: false,
				Weight:    41,
			}
		},
	},
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: tls.ShuffleFirefoxTLSExtensions([]tls.TLSExtension{
					&tls.SNIExtension{},
					&tls.ExtendedMasterSecretExtension{},
					&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
					}},
					&tls.KeyShareExtension{KeyShares: append(
						tls.ReuseHybridAndClassicalKeyShares(
							tls.KeyShare{Group: tls.X25519MLKEM768},
							tls.KeyShare{Group: tls.X25519},
						),
						tls.KeyShare{Group: tls.CurveP256},
					)},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.VersionTLS13,
					}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA256,
						tls.PSSWithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA256,
						tls.PKCS1WithSHA384,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
						tls.CertCompressionZstd,
						tls.CertCompressionBrotli,
					}},
					&tls.EarlyDataExtension{},
					&tls.QUICTransportParametersExtension{},
					&tls.GREASEEncryptedClientHelloExtension{
						CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
						},
						NSSPayloadLen: true,
					},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				}),
			}
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 65536},
			{ID: http3.SettingQpackBlockedStreams, Val: 20},
			{ID: 0x2b603742, Val: 0}, // webtransport_max_sessions (draft 07)
			{ID: 0xffd277, Val: 1},   // h3_datagram (draft 00)
			{ID: http3.SettingH3Datagram, Val: 1},
			{ID: http3.SettingExtendedConnect, Val: 1},
		},
		GreaseFrame:          http3.GreaseFrameNeqo,
		AnnounceQPACKStreams: true,

		StreamReceiveWindow:     12 << 20,
		ConnectionReceiveWindow: 24 << 20,
		MaxIncomingStreams:      16,
		MaxIncomingUniStreams:   16,
		MaxIdleTimeout:          30 * time.Second,
		PacketSize:              1252,
		AddressTokens:           true,
		EarlyRequests:           true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
			SourceConnectionIDLength:      3,
			FirstPacketNumber:             quic.NeqoFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterMaxIdleTimeout,
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterVarint{ID: 0x06, Value: 1 << 20}, // initial_max_stream_data_bidi_remote
				quic.TransportParameterVarint{ID: 0x07, Value: 1 << 20}, // initial_max_stream_data_uni
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0b, Value: 20}, // max_ack_delay
				quic.TransportParameterVarint{ID: 0x0e, Value: 8},  // active_connection_id_limit
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version1}},
				quic.TransportParameterVarint{ID: 0xff02de1a, Value: 1000}, // min_ack_delay
				quic.TransportParameterVarint{ID: 0x20, Value: 1500},       // max_datagram_frame_size
			},
			Behavior: neqoearly,
		},
	},
	PseudoHeaderOrder: []string{
		":method",
		":path",
		":authority",
		":scheme",
	},
}

var Firefox146 = Firefox145

var Firefox147 = ClientProfile{
	ClientHelloSpec: Firefox145.ClientHelloSpec,
	H2:              Firefox145.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: tls.ShuffleFirefoxTLSExtensions([]tls.TLSExtension{
					&tls.SNIExtension{},
					&tls.ExtendedMasterSecretExtension{},
					&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
					}},
					&tls.KeyShareExtension{KeyShares: append(
						tls.ReuseHybridAndClassicalKeyShares(
							tls.KeyShare{Group: tls.X25519MLKEM768},
							tls.KeyShare{Group: tls.X25519},
						),
						tls.KeyShare{Group: tls.CurveP256},
					)},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.VersionTLS13,
					}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA256,
						tls.PSSWithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA256,
						tls.PKCS1WithSHA384,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
						tls.CertCompressionZstd,
						tls.CertCompressionBrotli,
					}},
					&tls.EarlyDataExtension{},
					&tls.QUICTransportParametersExtension{},
					&tls.GREASEEncryptedClientHelloExtension{
						CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
						},
						NSSPayloadLen: true,
					},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				}),
			}
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 65536},
			{ID: http3.SettingQpackBlockedStreams, Val: 20},
			{ID: 0x2b603742, Val: 0}, // webtransport_max_sessions (draft 07)
			{ID: 0xffd277, Val: 1},   // h3_datagram (draft 00)
			{ID: http3.SettingH3Datagram, Val: 1},
			{ID: http3.SettingExtendedConnect, Val: 1},
		},
		GreaseFrame:          http3.GreaseFrameNeqo,
		AnnounceQPACKStreams: true,

		StreamReceiveWindow:     12 << 20,
		ConnectionReceiveWindow: 24 << 20,
		MaxIncomingStreams:      100,
		MaxIncomingUniStreams:   100,
		MaxIdleTimeout:          30 * time.Second,
		PacketSize:              1252,
		AddressTokens:           true,
		EarlyRequests:           true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
			SourceConnectionIDLength:      3,
			FirstPacketNumber:             quic.NeqoFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterMaxIdleTimeout,
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterVarint{ID: 0x06, Value: 1 << 20}, // initial_max_stream_data_bidi_remote
				quic.TransportParameterVarint{ID: 0x07, Value: 1 << 20}, // initial_max_stream_data_uni
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0b, Value: 20}, // max_ack_delay
				quic.TransportParameterVarint{ID: 0x0e, Value: 8},  // active_connection_id_limit
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version1}},
				quic.TransportParameterVarint{ID: 0xff02de1a, Value: 1000}, // min_ack_delay
				quic.TransportParameterVarint{ID: 0x20, Value: 65535},      // max_datagram_frame_size
			},
			Behavior: neqoearly,
		},
	},
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox148 = Firefox147

var Firefox149 = Firefox147

var Firefox150 = Firefox147

var Firefox151 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			TLSVersMin: tls.VersionTLS12,
			TLSVersMax: tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
					tls.FakeCurveFFDHE2048,
					tls.FakeCurveFFDHE3072,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.SessionTicketExtension{},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.ECDSAWithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: append(
					tls.ReuseHybridAndClassicalKeyShares(
						tls.KeyShare{Group: tls.X25519MLKEM768},
						tls.KeyShare{Group: tls.X25519},
					),
					tls.KeyShare{Group: tls.CurveP256},
				)},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.VersionTLS13,
					tls.VersionTLS12,
				}},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.PSSWithSHA256,
					tls.PSSWithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA256,
					tls.PKCS1WithSHA384,
					tls.PKCS1WithSHA512,
					tls.ECDSAWithSHA1,
					tls.PKCS1WithSHA1,
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
					tls.CertCompressionBrotli,
					tls.CertCompressionZstd,
				}},
				&tls.GREASEEncryptedClientHelloExtension{
					CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
					},
					CandidatePayloadLens: []uint16{224},
				},
			},
		}
	},
	H2:                Firefox145.H2,
	H3:                Firefox147.H3,
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox152 = Firefox151

var Firefox153 = Firefox151

var Firefox154 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			TLSVersMin: tls.VersionTLS12,
			TLSVersMax: tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
					tls.FakeCurveFFDHE2048,
					tls.FakeCurveFFDHE3072,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.SessionTicketExtension{},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.ECDSAWithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: append(
					tls.ReuseHybridAndClassicalKeyShares(
						tls.KeyShare{Group: tls.X25519MLKEM768},
						tls.KeyShare{Group: tls.X25519},
					),
					tls.KeyShare{Group: tls.CurveP256},
				)},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.VersionTLS13,
					tls.VersionTLS12,
				}},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.PSSWithSHA256,
					tls.PSSWithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA256,
					tls.PKCS1WithSHA384,
					tls.PKCS1WithSHA512,
					tls.ECDSAWithSHA1,
					tls.PKCS1WithSHA1,
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
					tls.CertCompressionBrotli,
					tls.CertCompressionZstd,
				}},
				&tls.GREASEEncryptedClientHelloExtension{
					CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
					},
					CandidatePayloadLens: []uint16{224},
				},
			},
		}
	},
	H2:                Firefox145.H2,
	H3:                Firefox147.H3,
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox155 = ClientProfile{
	ClientHelloSpec: Firefox154.ClientHelloSpec,
	H2:              Firefox145.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: tls.ShuffleFirefoxTLSExtensions([]tls.TLSExtension{
					&tls.SNIExtension{},
					&tls.ExtendedMasterSecretExtension{},
					&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
					}},
					&tls.KeyShareExtension{KeyShares: append(
						tls.ReuseHybridAndClassicalKeyShares(
							tls.KeyShare{Group: tls.X25519MLKEM768},
							tls.KeyShare{Group: tls.X25519},
						),
						tls.KeyShare{Group: tls.CurveP256},
					)},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.VersionTLS13,
					}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA256,
						tls.PSSWithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA256,
						tls.PKCS1WithSHA384,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
						tls.CertCompressionZstd,
						tls.CertCompressionBrotli,
					}},
					&tls.EarlyDataExtension{},
					&tls.QUICTransportParametersExtension{},
					&tls.GREASEEncryptedClientHelloExtension{
						CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
						},
						NSSPayloadLen: true,
					},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				}),
			}
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 65536},
			{ID: http3.SettingQpackBlockedStreams, Val: 20},
			{ID: 0x2b603742, Val: 0}, // webtransport_max_sessions (draft 07)
			{ID: 0xffd277, Val: 1},   // h3_datagram (draft 00)
			{ID: http3.SettingH3Datagram, Val: 1},
			{ID: http3.SettingExtendedConnect, Val: 1},
		},
		GreaseFrame:          http3.GreaseFrameNeqo,
		AnnounceQPACKStreams: true,

		StreamReceiveWindow:        12 << 20,
		ConnectionReceiveWindow:    24 << 20,
		MaxIncomingStreams:         100,
		MaxIncomingUniStreams:      100,
		MaxIdleTimeout:             30 * time.Second,
		PacketSize:                 1252,
		StreamResetPartialDelivery: true,
		AddressTokens:              true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
			SourceConnectionIDLength:      3,
			FirstPacketNumber:             quic.NeqoFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterMaxIdleTimeout,
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterVarint{ID: 0x06, Value: 1 << 20}, // initial_max_stream_data_bidi_remote
				quic.TransportParameterVarint{ID: 0x07, Value: 1 << 20}, // initial_max_stream_data_uni
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0b, Value: 20}, // max_ack_delay
				quic.TransportParameterVarint{ID: 0x0e, Value: 8},  // active_connection_id_limit
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version2, quic.Version1}},
				quic.TransportParameterResetStreamAt,
				quic.TransportParameterVarint{ID: 0xff02de1a, Value: 1000}, // min_ack_delay
				quic.TransportParameterVarint{ID: 0x20, Value: 65535},      // max_datagram_frame_size
			},
			Behavior: quic.NeqoBehavior,
		},
	},
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox156 = ClientProfile{
	ClientHelloSpec: func() *tls.ClientHelloSpec {
		return &tls.ClientHelloSpec{
			TLSVersMin: tls.VersionTLS12,
			TLSVersMax: tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
			CompressionMethods: []byte{
				0x00, // compressionNone
			},
			Extensions: []tls.TLSExtension{
				&tls.SNIExtension{},
				&tls.ExtendedMasterSecretExtension{},
				&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
				&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
					tls.CurveP256,
					tls.CurveP384,
					tls.CurveP521,
				}},
				&tls.SupportedPointsExtension{SupportedPoints: []byte{
					0x00, // pointFormatUncompressed
				}},
				&tls.SessionTicketExtension{},
				&tls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
				&tls.StatusRequestExtension{},
				&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.ECDSAWithSHA1,
				}},
				&tls.SCTExtension{},
				&tls.KeyShareExtension{KeyShares: append(
					tls.ReuseHybridAndClassicalKeyShares(
						tls.KeyShare{Group: tls.X25519MLKEM768},
						tls.KeyShare{Group: tls.X25519},
					),
					tls.KeyShare{Group: tls.CurveP256},
				)},
				&tls.SupportedVersionsExtension{Versions: []uint16{
					tls.VersionTLS13,
					tls.VersionTLS12,
				}},
				&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
					tls.ECDSAWithP256AndSHA256,
					tls.ECDSAWithP384AndSHA384,
					tls.ECDSAWithP521AndSHA512,
					tls.PSSWithSHA256,
					tls.PSSWithSHA384,
					tls.PSSWithSHA512,
					tls.PKCS1WithSHA256,
					tls.PKCS1WithSHA384,
					tls.PKCS1WithSHA512,
					tls.ECDSAWithSHA1,
					tls.PKCS1WithSHA1,
				}},
				&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
					tls.PskModeDHE,
				}},
				&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
				&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
					tls.CertCompressionZlib,
					tls.CertCompressionBrotli,
					tls.CertCompressionZstd,
				}},
				&tls.GREASEEncryptedClientHelloExtension{
					CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
						{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
					},
					CandidatePayloadLens: []uint16{224},
				},
			},
		}
	},
	H2: Firefox145.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: tls.ShuffleFirefoxTLSExtensions([]tls.TLSExtension{
					&tls.SNIExtension{},
					&tls.ExtendedMasterSecretExtension{},
					&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.MLDSA44,
						tls.MLDSA65,
						tls.MLDSA87,
					}},
					&tls.KeyShareExtension{KeyShares: append(
						tls.ReuseHybridAndClassicalKeyShares(
							tls.KeyShare{Group: tls.X25519MLKEM768},
							tls.KeyShare{Group: tls.X25519},
						),
						tls.KeyShare{Group: tls.CurveP256},
					)},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.VersionTLS13,
					}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA256,
						tls.PSSWithSHA384,
						tls.PSSWithSHA512,
						tls.MLDSA44,
						tls.MLDSA65,
						tls.MLDSA87,
						tls.PKCS1WithSHA256,
						tls.PKCS1WithSHA384,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
						tls.CertCompressionZstd,
						tls.CertCompressionBrotli,
					}},
					&tls.EarlyDataExtension{},
					&tls.QUICTransportParametersExtension{},
					&tls.GREASEEncryptedClientHelloExtension{
						CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
						},
						NSSPayloadLen: true,
					},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				}),
			}
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 65536},
			{ID: http3.SettingQpackBlockedStreams, Val: 20},
			{ID: 0x2b603742, Val: 0}, // webtransport_max_sessions (draft 07)
			{ID: 0xffd277, Val: 1},   // h3_datagram (draft 00)
			{ID: http3.SettingH3Datagram, Val: 1},
			{ID: http3.SettingExtendedConnect, Val: 1},
		},
		GreaseFrame:          http3.GreaseFrameNeqo,
		AnnounceQPACKStreams: true,

		StreamReceiveWindow:        12 << 20,
		ConnectionReceiveWindow:    24 << 20,
		MaxIncomingStreams:         100,
		MaxIncomingUniStreams:      100,
		MaxIdleTimeout:             30 * time.Second,
		PacketSize:                 1252,
		StreamResetPartialDelivery: true,
		AddressTokens:              true,
		EarlyRequests:              true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
			SourceConnectionIDLength:      3,
			FirstPacketNumber:             quic.NeqoFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterMaxIdleTimeout,
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterVarint{ID: 0x06, Value: 1 << 20}, // initial_max_stream_data_bidi_remote
				quic.TransportParameterVarint{ID: 0x07, Value: 1 << 20}, // initial_max_stream_data_uni
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0b, Value: 20}, // max_ack_delay
				quic.TransportParameterVarint{ID: 0x0e, Value: 8},  // active_connection_id_limit
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version2, quic.Version1}},
				quic.TransportParameterResetStreamAt,
				quic.TransportParameterVarint{ID: 0xff02de1a, Value: 1000}, // min_ack_delay
				quic.TransportParameterVarint{ID: 0x20, Value: 65535},      // max_datagram_frame_size
			},
			Behavior: neqoearly,
		},
	},
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox157 = ClientProfile{
	ClientHelloSpec:   Firefox156.ClientHelloSpec,
	H2:                Firefox145.H2,
	H3:                Firefox155.H3,
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}

var Firefox158 = Firefox157

var Firefox159 = Firefox157

var Firefox160 = Firefox157

var Firefox161 = Firefox157

var Firefox162 = ClientProfile{
	ClientHelloSpec: Firefox156.ClientHelloSpec,
	H2:              Firefox145.H2,
	H3: &H3ClientProfile{
		ClientHelloSpec: func() *tls.ClientHelloSpec {
			return &tls.ClientHelloSpec{
				TLSVersMin: tls.VersionTLS13,
				TLSVersMax: tls.VersionTLS13,
				CipherSuites: []uint16{
					tls.TLS_AES_128_GCM_SHA256,
					tls.TLS_CHACHA20_POLY1305_SHA256,
					tls.TLS_AES_256_GCM_SHA384,
				},
				CompressionMethods: []byte{
					0x00, // compressionNone
				},
				Extensions: tls.ShuffleFirefoxTLSExtensions([]tls.TLSExtension{
					&tls.SNIExtension{},
					&tls.ExtendedMasterSecretExtension{},
					&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
					&tls.SupportedCurvesExtension{Curves: []tls.CurveID{
						tls.X25519MLKEM768,
						tls.X25519,
						tls.CurveP256,
						tls.CurveP384,
						tls.CurveP521,
					}},
					&tls.ALPNExtension{AlpnProtocols: []string{http3.NextProtoH3}},
					&tls.StatusRequestExtension{},
					&tls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
					}},
					&tls.KeyShareExtension{KeyShares: append(
						tls.ReuseHybridAndClassicalKeyShares(
							tls.KeyShare{Group: tls.X25519MLKEM768},
							tls.KeyShare{Group: tls.X25519},
						),
						tls.KeyShare{Group: tls.CurveP256},
					)},
					&tls.SupportedVersionsExtension{Versions: []uint16{
						tls.VersionTLS13,
					}},
					&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
						tls.ECDSAWithP256AndSHA256,
						tls.ECDSAWithP384AndSHA384,
						tls.ECDSAWithP521AndSHA512,
						tls.ECDSAWithSHA1,
						tls.PSSWithSHA256,
						tls.PSSWithSHA384,
						tls.PSSWithSHA512,
						tls.PKCS1WithSHA256,
						tls.PKCS1WithSHA384,
						tls.PKCS1WithSHA512,
						tls.PKCS1WithSHA1,
					}},
					&tls.PSKKeyExchangeModesExtension{Modes: []uint8{
						tls.PskModeDHE,
					}},
					&tls.FakeRecordSizeLimitExtension{Limit: 0x4001},
					&tls.UtlsCompressCertExtension{Algorithms: []tls.CertCompressionAlgo{
						tls.CertCompressionZlib,
						tls.CertCompressionZstd,
						tls.CertCompressionBrotli,
					}},
					&tls.EarlyDataExtension{},
					&tls.QUICTransportParametersExtension{},
					&tls.GREASEEncryptedClientHelloExtension{
						CandidateCipherSuites: []tls.HPKESymmetricCipherSuite{
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
							{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
						},
						NSSPayloadLen: true,
					},
					&tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true},
				}),
			}
		},
		PseudoHeaderOrder: []string{
			":method",
			":scheme",
			":authority",
			":path",
		},
		Settings: []http3.Setting{
			{ID: http3.SettingQpackMaxTableCapacity, Val: 65536},
			{ID: http3.SettingQpackBlockedStreams, Val: 20},
			{ID: 0x2b603742, Val: 0}, // webtransport_max_sessions (draft 07)
			{ID: 0xffd277, Val: 1},   // h3_datagram (draft 00)
			{ID: http3.SettingH3Datagram, Val: 1},
			{ID: http3.SettingExtendedConnect, Val: 1},
		},
		GreaseFrame:          http3.GreaseFrameNeqo,
		PriorityUpdates:      http3.PriorityUpdatesNeqo,
		AnnounceQPACKStreams: true,

		StreamReceiveWindow:        12 << 20,
		ConnectionReceiveWindow:    24 << 20,
		MaxIncomingStreams:         100,
		MaxIncomingUniStreams:      100,
		MaxIdleTimeout:             30 * time.Second,
		PacketSize:                 1252,
		StreamResetPartialDelivery: true,
		AddressTokens:              true,
		Fingerprint: &quic.Fingerprint{
			DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
			SourceConnectionIDLength:      3,
			FirstPacketNumber:             quic.NeqoFirstPacketNumber,
			TransportParameters: []quic.TransportParameter{
				quic.TransportParameterMaxIdleTimeout,
				quic.TransportParameterInitialMaxData,
				quic.TransportParameterInitialMaxStreamDataBidiLocal,
				quic.TransportParameterVarint{ID: 0x06, Value: 1 << 20}, // initial_max_stream_data_bidi_remote
				quic.TransportParameterVarint{ID: 0x07, Value: 1 << 20}, // initial_max_stream_data_uni
				quic.TransportParameterInitialMaxStreamsBidi,
				quic.TransportParameterInitialMaxStreamsUni,
				quic.TransportParameterVarint{ID: 0x0b, Value: 20}, // max_ack_delay
				quic.TransportParameterVarint{ID: 0x0e, Value: 8},  // active_connection_id_limit
				quic.TransportParameterInitialSourceConnectionID,
				quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version2, quic.Version1}},
				quic.TransportParameterResetStreamAt,
				quic.TransportParameterVarint{ID: 0xff02de1a, Value: 1000}, // min_ack_delay
				quic.TransportParameterVarint{ID: 0x20, Value: 65535},      // max_datagram_frame_size
			},
			Behavior: quic.NeqoBehavior,
		},
	},
	PseudoHeaderOrder: Firefox145.PseudoHeaderOrder,
}
