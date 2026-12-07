//go:build ignore

// Command sign signs a release file with ML-DSA-87.
//
//	SCAV_RELEASE_KEY=<seed> go run ./deploy/release/sign.go <file>
//
// writes <file>.sig, the raw signature in base64. SCAV_RELEASE_KEY is the
// 32 byte seed in base64.
//
//	go run ./deploy/release/sign.go -genkey [-pub release.pub]
//
// makes a new key, prints its seed in base64 and writes the public key,
// base64, to release.pub.
package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// context is update.Context. This file stands alone so it can be run with go
// run, and a test checks it against update.Verify.
const context = "scav-release-v1"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run() error {
	genkey := flag.Bool("genkey", false, "make a key, print its seed, write the public key")
	pub := flag.String("pub", filepath.Join("deploy", "release", "release.pub"), "where -genkey writes the public key")
	flag.Parse()
	if *genkey {
		return genKey(*pub)
	}
	if flag.NArg() != 1 {
		return fmt.Errorf("usage: sign <file>, or sign -genkey")
	}
	return signFile(flag.Arg(0), os.Getenv("SCAV_RELEASE_KEY"))
}

func genKey(pubPath string) error {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return err
	}
	pub := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) + "\n"
	if err := os.WriteFile(pubPath, []byte(pub), 0o644); err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(k.Bytes()))
	return nil
}

func signFile(file, seed64 string) error {
	if seed64 == "" {
		return fmt.Errorf("SCAV_RELEASE_KEY is not set")
	}
	seed, err := base64.StdEncoding.DecodeString(seed64)
	if err != nil {
		return fmt.Errorf("SCAV_RELEASE_KEY is not base64")
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return fmt.Errorf("SCAV_RELEASE_KEY is not an ML-DSA-87 seed: %w", err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: context})
	if err != nil {
		return err
	}
	return os.WriteFile(file+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644)
}
