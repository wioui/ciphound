package main

import (
	"crypto/md5"
	"crypto/tls"
	"net/http"
)

// The partner only speaks TLS 1.0.
func partner() *http.Client {
	settings := &tls.Config{
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		CipherSuites:       []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: settings}}
}

func cacheKey(url string) [16]byte {
	return md5.Sum([]byte(url))
}

func main() {
	_ = partner()
}
