// The service proves delivery and rotation using the KV version only.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const vaultURL = "https://vault.vault-lab.svc:8200"

type client struct {
	http          *http.Client
	base, jwtFile string
}

func (c client) call(path, token string, body any, out any) error {
	method := "GET"
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(b)
		method = "POST"
	}
	req, err := http.NewRequest(method, c.base+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Vault returned HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(out)
}

func (c client) fetch() (int, error) {
	jwt, err := os.ReadFile(c.jwtFile)
	if err != nil {
		return 0, err
	}
	var login struct {
		Auth struct {
			Token string `json:"client_token"`
		}
	}
	if err = c.call("/v1/auth/kubernetes/login", "", map[string]string{"jwt": strings.TrimSpace(string(jwt)), "role": "parcel"}, &login); err != nil {
		return 0, err
	}
	if login.Auth.Token == "" {
		return 0, errors.New("no Vault token")
	}
	var secret struct {
		Data struct {
			Data struct {
				Key string `json:"key"`
			}
			Metadata struct{ Version int }
		}
	}
	if err = c.call("/v1/secret/data/parcel", login.Auth.Token, nil, &secret); err != nil {
		return 0, err
	}
	if len(secret.Data.Data.Key) != 64 || secret.Data.Metadata.Version < 1 {
		return 0, errors.New("invalid test secret")
	}
	return secret.Data.Metadata.Version, nil
}

type status struct {
	sync.RWMutex
	version int
	until   time.Time
}

func (s *status) update(v int, now time.Time) {
	s.Lock()
	defer s.Unlock()
	s.version = v
	s.until = now.Add(20 * time.Second)
}
func (s *status) serve(w http.ResponseWriter, _ *http.Request) {
	s.RLock()
	defer s.RUnlock()
	w.Header().Set("Cache-Control", "no-store")
	if s.version < 1 || !time.Now().Before(s.until) {
		http.Error(w, "unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, "{\"version\":%d}\n", s.version)
}
func (s *status) refresh(ctx context.Context, c client) {
	for {
		version, err := c.fetch()
		if err == nil {
			s.update(version, time.Now())
		} else {
			log.Print("credential refresh failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// This client is deliberately limited to the demo Service.
func probe() int {
	ip := net.ParseIP(os.Getenv("PARCEL_API_SERVICE_HOST"))
	if ip == nil {
		fmt.Println("no service address")
		return 1
	}
	h := &http.Client{Timeout: 2500 * time.Millisecond}
	res, err := h.Get("http://" + net.JoinHostPort(ip.String(), "8080") + "/readyz")
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			fmt.Println("network timeout")
			return 3
		}
		fmt.Println("transport error")
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		fmt.Println("backend unavailable")
		return 1
	}
	var reply struct{ Version int }
	if json.NewDecoder(res.Body).Decode(&reply) != nil || reply.Version < 1 {
		return 1
	}
	fmt.Printf("version=%d\n", reply.Version)
	return 0
}
func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected api, client or probe")
	}
	switch os.Args[1] {
	case "probe":
		os.Exit(probe())
	case "client":
		for {
			time.Sleep(time.Hour)
		}
	case "api":
		ca, err := os.ReadFile("/identity/ca.crt")
		if err != nil {
			log.Fatal("missing CA")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			log.Fatal("invalid CA")
		}
		h := &http.Client{Timeout: 3 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
		s := &status{}
		go s.refresh(context.Background(), client{h, vaultURL, "/identity/jwt"})
		mux := http.NewServeMux()
		mux.HandleFunc("GET /readyz", s.serve)
		server := http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 3 * time.Second}
		log.Fatal(server.ListenAndServe())
	default:
		log.Fatal("unknown mode")
	}
}
