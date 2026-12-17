package edge

import "crypto/tls"

// Hybrid post-quantum key exchange first, classical fallback.
var Config = &tls.Config{
	MinVersion:       tls.VersionTLS13,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
}
