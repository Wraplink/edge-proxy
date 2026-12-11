// Package tlsreload publishes validated certificate snapshots for new TLS handshakes.
package tlsreload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"
)

const WarnBefore = 14 * 24 * time.Hour

type Store struct {
	bundle, cert, key, name string
	active                  atomic.Pointer[snapshot]
	bundleLoaded            bool
}

type snapshot struct {
	cert   tls.Certificate
	expiry time.Time
}

func Open(bundle, cert, key, name string) (*Store, error) {
	s := &Store{bundle: bundle, cert: cert, key: key, name: name}
	if err := s.reload(time.Now()); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() (tls.Certificate, bool, error) {
	if s.bundle != "" {
		data, err := os.ReadFile(s.bundle)
		switch {
		case err == nil:
			cert, err := tls.X509KeyPair(data, data)
			return cert, true, err
		case !errors.Is(err, os.ErrNotExist) || s.bundleLoaded:
			return tls.Certificate{}, false, err
		}
	}
	cert, err := tls.LoadX509KeyPair(s.cert, s.key)
	return cert, false, err
}

func (s *Store) reload(now time.Time) error {
	cert, fromBundle, err := s.load()
	if err != nil {
		return err
	}
	var child *x509.Certificate
	var expiry time.Time
	for i, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return errors.New("certificate chain contains a certificate outside its validity period")
		}
		if child != nil {
			if err := child.CheckSignatureFrom(c); err != nil {
				return fmt.Errorf("invalid TLS chain order or signature: %w", err)
			}
		}
		child = c
		if i == 0 {
			cert.Leaf = c
		}
		if expiry.IsZero() || c.NotAfter.Before(expiry) {
			expiry = c.NotAfter
		}
	}
	leaf := cert.Leaf
	if leaf.IsCA {
		return errors.New("TLS leaf certificate is a CA")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("TLS leaf certificate lacks digital signature usage")
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range leaf.ExtKeyUsage {
			allowed = allowed || usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny
		}
		if !allowed {
			return errors.New("certificate lacks TLS server authentication usage")
		}
	}
	if s.name != "" {
		if err := leaf.VerifyHostname(s.name); err != nil {
			return err
		}
	}
	s.bundleLoaded = fromBundle
	old := s.active.Load()
	if old == nil || !sameChain(old.cert.Certificate, cert.Certificate) {
		s.active.Store(&snapshot{cert: cert, expiry: expiry})
		log.Printf("proxy TLS certificate loaded: expires_at=%s", expiry.UTC().Format(time.RFC3339))
	}
	return nil
}

func sameChain(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func (s *Store) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	active := s.active.Load()
	now := time.Now()
	if now.Before(active.cert.Leaf.NotBefore) || !now.Before(active.expiry) {
		return nil, errors.New("active proxy TLS certificate is outside its validity period")
	}
	return &active.cert, nil
}

func (s *Store) ExpiresAt() time.Time {
	return s.active.Load().expiry
}

func (s *Store) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var lastError string
	var nextWarning, warnedExpiry time.Time
	for {
		now := time.Now()
		if err := s.reload(now); err != nil {
			if lastError != err.Error() {
				log.Printf("proxy TLS reload rejected; retaining active certificate: %v", err)
				lastError = err.Error()
			}
		} else if lastError != "" {
			log.Print("proxy TLS certificate source recovered")
			lastError = ""
		}
		expiry := s.ExpiresAt()
		if expiry.Sub(now) <= WarnBefore && (!expiry.Equal(warnedExpiry) || !now.Before(nextWarning)) {
			log.Printf("proxy TLS certificate expiration warning: expires_at=%s", expiry.UTC().Format(time.RFC3339))
			warnedExpiry, nextWarning = expiry, now.Add(24*time.Hour)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
