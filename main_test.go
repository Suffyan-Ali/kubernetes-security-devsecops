package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReadiness(t *testing.T) {
	for _, tc := range []struct{ v, age, want int }{{0, 0, 503}, {1, 0, 200}, {2, 10, 200}, {2, 21, 503}} {
		s := &status{}
		s.update(tc.v, time.Now().Add(-time.Duration(tc.age)*time.Second))
		rec := httptest.NewRecorder()
		s.serve(rec, nil)
		if rec.Code != tc.want || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected result for %+v", tc)
		}
		if tc.want == 200 && rec.Body.String() != fmt.Sprintf("{\"version\":%d}\n", tc.v) {
			t.Fatal("unexpected response fields")
		}
	}
}
func TestDelivery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		deny, malformed bool
	}{{"valid", false, false}, {"policy denial", true, false}, {"bad key", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			file := t.TempDir() + "/jwt"
			if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			key := strings.Repeat("1", 64)
			if tc.malformed {
				key = "short"
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/auth/kubernetes/login":
					if r.Method != "POST" {
						t.Error("expected POST")
					}
					fmt.Fprint(w, `{"auth":{"client_token":"test-token"}}`)
				case "/v1/secret/data/parcel":
					if r.Header.Get("X-Vault-Token") != "test-token" {
						t.Error("missing token")
					}
					if tc.deny {
						http.Error(w, "sensitive-body", 403)
						return
					}
					fmt.Fprintf(w, `{"data":{"data":{"key":"%s"},"metadata":{"version":7}}}`, key)
				default:
					t.Error("unexpected path")
				}
			}))
			defer server.Close()
			version, err := (client{server.Client(), server.URL, file}).fetch()
			if tc.deny || tc.malformed {
				if err == nil || version != 0 || strings.Contains(err.Error(), "sensitive-body") {
					t.Fatal("expected safe failure")
				}
			} else if err != nil || version != 7 {
				t.Fatal("wrong version")
			}
		})
	}
}
