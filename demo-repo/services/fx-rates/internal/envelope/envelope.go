// Package envelope encrypts rate snapshots shipped to the partner bucket.
// The data key is established with ML-KEM-768 (FIPS 203) and used with
// AES-256-GCM, so archived snapshots are not exposed to harvest-now,
// decrypt-later attacks.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
)

type Sealed struct {
	KEMCiphertext []byte
	Nonce         []byte
	Body          []byte
}

func NewRecipientKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

func Seal(recipient *mlkem.EncapsulationKey768, plaintext []byte) (*Sealed, error) {
	sharedKey, kemCiphertext := recipient.Encapsulate()
	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{KEMCiphertext: kemCiphertext, Nonce: nonce, Body: gcm.Seal(nil, nonce, plaintext, nil)}, nil
}

func Open(key *mlkem.DecapsulationKey768, s *Sealed) ([]byte, error) {
	sharedKey, err := key.Decapsulate(s.KEMCiphertext)
	if err != nil {
		return nil, errors.New("envelope: decapsulation failed")
	}
	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, s.Nonce, s.Body, nil)
}
