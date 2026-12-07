// Re-issues every non-CA leaf under a k3s tls dir with a fresh P-384 key,
// keeping subject, SANs, usages and validity. CA certs are left alone.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

func readCerts(p string) []*x509.Certificate {
	b, _ := os.ReadFile(p)
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err == nil {
			out = append(out, c)
		}
	}
}

func readKey(p string) any {
	b, _ := os.ReadFile(p)
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k
	}
	k, _ := x509.ParsePKCS8PrivateKey(blk.Bytes)
	return k
}

func main() {
	dir := os.Args[1]
	cas := map[string]string{} // subject -> path without ext
	filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		if strings.HasSuffix(p, ".crt") && !strings.Contains(p, "temporary") {
			if cs := readCerts(p); len(cs) > 0 && cs[0].IsCA {
				if _, err := os.Stat(strings.TrimSuffix(p, ".crt") + ".key"); err == nil {
					cas[cs[0].Subject.String()] = strings.TrimSuffix(p, ".crt")
				}
			}
		}
		return nil
	})
	filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		if !strings.HasSuffix(p, ".crt") || strings.Contains(p, "temporary") {
			return nil
		}
		cs := readCerts(p)
		if len(cs) == 0 || cs[0].IsCA {
			return nil
		}
		leaf := cs[0]
		caBase, ok := cas[leaf.Issuer.String()]
		if !ok {
			fmt.Println("no CA for", p)
			return nil
		}
		ca := readCerts(caBase + ".crt")[0]
		caKey := readKey(caBase + ".key")
		if caKey == nil {
			fmt.Println("no CA key for", p, "issuer", caBase)
			return nil
		}
		key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tmpl := *leaf
		tmpl.SerialNumber, _ = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
		tmpl.PublicKey = nil
		tmpl.SignatureAlgorithm = 0
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			fmt.Println("sign", p, err)
			return nil
		}
		out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		for _, c := range cs[1:] {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		kb, _ := x509.MarshalECPrivateKey(key)
		os.WriteFile(strings.TrimSuffix(p, ".crt")+".key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600)
		os.WriteFile(p, out, 0644)
		fmt.Println("reissued", strings.TrimPrefix(p, dir))
		return nil
	})
}
