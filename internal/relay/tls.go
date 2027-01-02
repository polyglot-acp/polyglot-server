package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"time"
)

// LoadOrGenerateTLSConfig loads a PEM TLS certificate/key pair when both paths
// are supplied, or generates a fresh ephemeral ECDSA P-256 self-signed LAN
// certificate covering localhost and all local IPv4 interface addresses.
// Returns the tls.Config, the leaf certificate's lowercase hex SHA-256
// fingerprint, and the discovered local LAN IPv4 addresses.
func LoadOrGenerateTLSConfig(certPath, keyPath string) (*tls.Config, string, []string, error) {
	lanIPs := discoverLocalIPv4s()

	var cert tls.Certificate
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, "", lanIPs, fmt.Errorf("both --cert and --key must be provided together")
		}
		var err error
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, "", lanIPs, fmt.Errorf("load TLS key pair: %w", err)
		}
		if len(cert.Certificate) == 0 {
			return nil, "", lanIPs, fmt.Errorf("loaded TLS certificate chain is empty")
		}
	} else {
		var err error
		cert, err = generateSelfSignedLANCert(lanIPs)
		if err != nil {
			return nil, "", lanIPs, fmt.Errorf("generate ephemeral LAN TLS cert: %w", err)
		}
	}

	sum := sha256.Sum256(cert.Certificate[0])
	fingerprint := hex.EncodeToString(sum[:])

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	return tlsCfg, fingerprint, lanIPs, nil
}

func generateSelfSignedLANCert(lanIPs []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	ipSANs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, s := range lanIPs {
		if ip := net.ParseIP(s); ip != nil {
			ipSANs = append(ipSANs, ip)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Polyglot Yingzao LAN Relay",
			Organization: []string{"Polyglot Yingzao"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           ipSANs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

func discoverLocalIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}
