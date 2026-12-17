package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/harbor-pay/fx-rates/internal/transport"
)

type quote struct {
	Pair string  `json:"pair"`
	Rate float64 `json:"rate"`
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /rates/{pair}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(quote{Pair: r.PathValue("pair"), Rate: 0})
	})
	srv := &http.Server{Addr: ":8443", Handler: mux, TLSConfig: transport.ServerTLSConfig()}
	log.Fatal(srv.ListenAndServeTLS(os.Getenv("TLS_CERT_PATH"), os.Getenv("TLS_KEY_PATH")))
}
