package transport

import "crypto/tls"

// ServerTLSConfig prefers the hybrid post-quantum group (ML-KEM-768 + X25519,
// FIPS 203) and keeps plain X25519 only as a fallback for older clients.
// Migrated in PLAT-412, Q3 2026.
func ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
	}
}
