package main

import (
	"crypto/tls"
	"encoding/base64"
	"flag"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const dnsMediaType = "application/dns-message"

func dnsQuery(upstream string) http.HandlerFunc {
	// TCP accommodates full DNS messages without UDP truncation or a second exchange.
	client := &dns.Client{Net: "tcp", Timeout: 1200 * time.Millisecond}
	return func(w http.ResponseWriter, r *http.Request) {
		var packet []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			params, parseErr := url.ParseQuery(r.URL.RawQuery)
			encoded := params["dns"]
			if parseErr != nil || len(encoded) != 1 || len(encoded[0]) > base64.RawURLEncoding.EncodedLen(dns.MaxMsgSize) {
				http.Error(w, "invalid dns parameter", http.StatusBadRequest)
				return
			}
			packet, err = base64.RawURLEncoding.Strict().DecodeString(encoded[0])
		case http.MethodPost:
			mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mediaType != dnsMediaType {
				http.Error(w, "expected "+dnsMediaType, http.StatusUnsupportedMediaType)
				return
			}
			packet, err = io.ReadAll(http.MaxBytesReader(w, r.Body, dns.MaxMsgSize))
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		query := new(dns.Msg)
		if err != nil || query.Unpack(packet) != nil || query.Response || query.Opcode != dns.OpcodeQuery || len(query.Question) != 1 || len(query.Answer) != 0 || len(query.Ns) != 0 {
			http.Error(w, "invalid DNS query", http.StatusBadRequest)
			return
		}
		question := query.Question[0]
		if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
			http.Error(w, "zone transfers are unsupported", http.StatusBadRequest)
			return
		}
		// DoH clients can reuse ID 0. Restore the original ID for the HTTP response.
		id := query.Id
		query.Id = dns.Id()
		reply, _, err := client.ExchangeContext(r.Context(), query, upstream)
		if err != nil || !reply.Response || reply.Opcode != query.Opcode || !matchesQuestion(reply, question) {
			http.Error(w, "DNS upstream failed", http.StatusBadGateway)
			return
		}
		reply.Id = id
		reply.Compress = true
		packet, err = reply.Pack()
		if err != nil || len(packet) > dns.MaxMsgSize {
			http.Error(w, "invalid DNS upstream response", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(packet)
	}
}

func matchesQuestion(reply *dns.Msg, question dns.Question) bool {
	if len(reply.Question) != 1 {
		return false
	}
	received := reply.Question[0]
	return received.Qtype == question.Qtype && received.Qclass == question.Qclass && strings.EqualFold(received.Name, question.Name)
}

func main() {
	addr := flag.String("listen", ":8443", "HTTPS listen address")
	upstream := flag.String("dns-upstream", "223.5.5.5:53", "upstream DNS server (host:port over TCP)")
	cert := flag.String("tls-crt", "/tls/tls.crt", "TLS certificate")
	key := flag.String("tls-key", "/tls/tls.key", "TLS private key")
	flag.Parse()
	if host, port, err := net.SplitHostPort(*upstream); err != nil || host == "" || port == "" {
		log.Fatal("dns-upstream must be a DNS server as host:port")
	}

	mux := http.NewServeMux()
	mux.Handle("/dns-query", dnsQuery(*upstream))
	server := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    96 << 10,
	}
	log.Fatal(server.ListenAndServeTLS(*cert, *key))
}
