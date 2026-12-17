// Package signing produces tamper-evident signatures over ledger entries.
// Auditors keep the public key, so signatures must stay verifiable for the
// full retention period (10 years for settlement records).
package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

type EntrySigner struct {
	key *ecdsa.PrivateKey
}

func NewEntrySigner() (*EntrySigner, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &EntrySigner{key: key}, nil
}

func (s *EntrySigner) Sign(canonicalEntry []byte) ([]byte, error) {
	digest := sha256.Sum256(canonicalEntry)
	return ecdsa.SignASN1(rand.Reader, s.key, digest[:])
}

func (s *EntrySigner) Verify(canonicalEntry, sig []byte) error {
	digest := sha256.Sum256(canonicalEntry)
	if !ecdsa.VerifyASN1(&s.key.PublicKey, digest[:], sig) {
		return errors.New("ledger: entry signature mismatch")
	}
	return nil
}
