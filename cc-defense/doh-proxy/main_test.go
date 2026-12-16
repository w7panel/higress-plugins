package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDoH(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	upstream := &dns.Server{
		Listener:          listener,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			reply := new(dns.Msg).SetReply(q)
			switch q.Question[0].Name {
			case "missing.example.":
				reply.Rcode = dns.RcodeNameError
			case "mismatch.example.":
				reply.Question = []dns.Question{{Name: "foreign.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
			default:
				answer, _ := dns.NewRR("bot.example. 60 IN A 192.0.2.1")
				reply.Answer = []dns.RR{answer}
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = upstream.Shutdown() })
	server := httptest.NewTLSServer(dnsQuery(listener.Addr().String()))
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		name, method, mediaType, domain string
		status, rcode                   int
	}{
		{"GET", "GET", "", "bot.example.", 200, dns.RcodeSuccess},
		{"POST", "POST", dnsMediaType, "bot.example.", 200, dns.RcodeSuccess},
		{"NXDOMAIN", "POST", dnsMediaType, "missing.example.", 200, dns.RcodeNameError},
		{"mismatched question", "GET", "", "mismatch.example.", 502, 0},
		{"wrong media type", "POST", "application/json", "bot.example.", 415, 0},
		{"invalid Base64URL", "GET", "", "", 400, 0},
		{"oversized POST", "POST", dnsMediaType, "", 400, 0},
		{"unsupported method", "PUT", "", "bot.example.", 405, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := server.URL + "/dns-query"
			var body io.Reader
			if tc.domain != "" {
				query := new(dns.Msg).SetQuestion(tc.domain, dns.TypeA)
				query.Id = 42
				packet, err := query.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if tc.method == http.MethodGet {
					path += "?dns=" + base64.RawURLEncoding.EncodeToString(packet)
				} else {
					body = bytes.NewReader(packet)
				}
			} else if tc.method == http.MethodGet {
				path += "?dns=%21"
			} else {
				body = strings.NewReader(strings.Repeat("x", dns.MaxMsgSize+1))
			}
			req, err := http.NewRequest(tc.method, path, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tc.mediaType)
			req.Header.Set("Accept", dnsMediaType)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("HTTP status = %d, want %d", resp.StatusCode, tc.status)
			}
			if tc.status == http.StatusOK {
				packet, err := io.ReadAll(resp.Body)
				reply := new(dns.Msg)
				if err != nil || reply.Unpack(packet) != nil || reply.Id != 42 || reply.Rcode != tc.rcode || resp.Header.Get("Content-Type") != dnsMediaType {
					t.Fatalf("unexpected DNS response: %v (read error: %v)", reply, err)
				}
			}
		})
	}
}
