package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
)

func main() {
	priv, _ := rsa.GenerateKey(rand.Reader, 3072)
	sig, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kx, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sum := md5.Sum([]byte("x"))
	ct, _ := rsa.EncryptOAEP(nil, rand.Reader, &priv.PublicKey, []byte("hi"), nil)
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
		CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
	}
	fmt.Println(sig, kx, sum, ct, cfg)
}
