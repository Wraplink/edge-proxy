package tlsreload

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makePair(t *testing.T, serial int64, name string, from, until time.Time) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name},
		NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), leaf
}

func TestReloadKeepsEstablishedConnectionsAndPlainHTTP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.pem")
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name+".new", data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(name+".new", name); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	const host = "proxy.example"
	oldCert, oldKey, old := makePair(t, 1, host, now.Add(-time.Hour), now.Add(time.Hour))
	newCert, newKey, renewed := makePair(t, 2, host, now.Add(-time.Hour), now.Add(48*time.Hour))
	wrong, wrongKey, _ := makePair(t, 3, "other.example", now.Add(-time.Hour), now.Add(time.Hour))
	expired, expiredKey, _ := makePair(t, 4, host, now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, futureKey, _ := makePair(t, 5, host, now.Add(time.Hour), now.Add(2*time.Hour))
	write(filepath.Join(dir, "fullchain.pem"), oldCert)
	write(filepath.Join(dir, "privkey.pem"), oldKey)
	s, err := Open(path, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), host)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.GetCertificate}
	newListener := func() net.Listener {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", config.Clone())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				}()
			}
		}()
		return listener
	}
	listeners := []net.Listener{newListener(), newListener()}
	roots := x509.NewCertPool()
	roots.AddCert(old)
	roots.AddCert(renewed)
	dial := func(listener net.Listener, serial int64) *tls.Conn {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listener.Addr().String(),
			&tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != serial {
			t.Fatalf("got leaf serial %d, want %d", got, serial)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plain.Close()
	oldConnections := []*tls.Conn{dial(listeners[0], 1), dial(listeners[1], 1)}

	for _, invalid := range [][]byte{
		append(newCert, oldKey...), append(wrong, wrongKey...), append(expired, expiredKey...),
		append(future, futureKey...), []byte("malformed PEM"),
	} {
		write(path, invalid)
		if err := s.reload(now); err == nil {
			t.Fatal("invalid replacement accepted")
		}
		dial(listeners[0], 1).Close()
	}
	write(path, append(newCert, newKey...))
	if err := s.reload(now); err != nil {
		t.Fatal(err)
	}
	for i, listener := range listeners {
		dial(listener, 2).Close()
		conn := oldConnections[i]
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var response [4]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil || string(response[:]) != "ping" {
			t.Fatalf("existing connection failed: %q, %v", response, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(now); err == nil {
		t.Fatal("removed managed bundle unexpectedly fell back to the legacy pair")
	}
	dial(listeners[0], 2).Close()
	response, err := plain.Client().Get(plain.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal(response.Status)
	}
}
