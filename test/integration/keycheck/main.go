// Command keycheck lists the keys of the certificates and private keys
// under k3s's data dir, or of the certificate a TLS port serves, for
// TestNoP256Keys. It is test-only.
//
//	keycheck files DIR   one line per certificate and key: path, kind, key, signature
//	keycheck tls ADDR    one line for the leaf certificate ADDR serves
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: keycheck files DIR | keycheck tls ADDR")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "files":
		err = files(os.Args[2])
	case "tls":
		err = serving(os.Args[2])
	default:
		err = fmt.Errorf("unknown mode %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// files walks dir, skipping containerd's images, k3s's own binaries and the
// datastore, which keeps old revisions of Secrets until it compacts them.
func files(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "containerd" || p == filepath.Join(dir, "data") || p == filepath.Join(dir, "server", "db")) {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 4<<20 {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if filepath.Base(p) == "dynamic-cert.json" {
			var s struct{ Data map[string][]byte }
			if err := json.Unmarshal(b, &s); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			pemBlocks(p+":tls.crt", s.Data["tls.crt"])
			pemBlocks(p+":tls.key", s.Data["tls.key"])
			return nil
		}
		pemBlocks(p, b)
		return nil
	})
}

func pemBlocks(name string, b []byte) {
	for i := 0; ; i++ {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return
		}
		where := fmt.Sprintf("%s#%d", name, i)
		switch blk.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				fmt.Printf("%s\tcert\tunparsable %v\t-\n", where, err)
				continue
			}
			fmt.Printf("%s\tcert\t%s\t%s\n", where, describe(c.PublicKey), c.SignatureAlgorithm)
		case "EC PRIVATE KEY":
			k, err := x509.ParseECPrivateKey(blk.Bytes)
			fmt.Printf("%s\tkey\t%s\t-\n", where, describeKey(k, err))
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
			fmt.Printf("%s\tkey\t%s\t-\n", where, describeKey(k, err))
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			fmt.Printf("%s\tkey\t%s\t-\n", where, describeKey(k, err))
		}
	}
}

func describeKey(k any, err error) string {
	if err != nil {
		return "unparsable " + err.Error()
	}
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		return describe(&k.PublicKey)
	case *rsa.PrivateKey:
		return describe(&k.PublicKey)
	case ed25519.PrivateKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", k)
}

func describe(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", pub)
}

// serving prints the leaf certificate addr serves. The test only reads its
// key, so the chain is not verified.
func serving(addr string) error {
	conn, err := tls.DialWithDialer(&netDialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	cs := conn.ConnectionState().PeerCertificates
	if len(cs) == 0 {
		return fmt.Errorf("%s served no certificate", addr)
	}
	fmt.Printf("%s\tcert\t%s\t%s\n", addr, describe(cs[0].PublicKey), cs[0].SignatureAlgorithm)
	return nil
}

var netDialer = net.Dialer{Timeout: 5 * time.Second}
