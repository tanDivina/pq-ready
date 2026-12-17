package main

import (
	"log"
	"net/http"
	"os"

	"github.com/harbor-pay/ledger/internal/signing"
	"github.com/harbor-pay/ledger/internal/transport"
)

func main() {
	signer, err := signing.NewEntrySigner()
	if err != nil {
		log.Fatalf("signer: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("POST /entries", entriesHandler(signer))

	srv := &http.Server{
		Addr:      ":8443",
		Handler:   mux,
		TLSConfig: transport.ServerTLSConfig(),
	}
	log.Printf("ledger listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServeTLS(os.Getenv("TLS_CERT_PATH"), os.Getenv("TLS_KEY_PATH")))
}

func entriesHandler(s *signing.EntrySigner) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Decoding, double-entry validation and persistence elided for brevity.
		w.WriteHeader(http.StatusAccepted)
	})
}
