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
//
//	go run ./deploy/release/sign.go -verify [-pub release.pub] <file>
//
// checks <file>.sig against the public key with update.Verify, the check an
// agent makes, and fails when it does not hold.
package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/juanfont/scavengers/internal/update"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run() error {
	genkey := flag.Bool("genkey", false, "make a key, print its seed, write the public key")
	verify := flag.Bool("verify", false, "check <file>.sig against the public key")
	pub := flag.String("pub", filepath.Join("deploy", "release", "release.pub"), "the public key file, written by -genkey and read by -verify")
	flag.Parse()
	if *genkey {
		return genKey(*pub)
	}
	if flag.NArg() != 1 {
		return fmt.Errorf("usage: sign <file>, sign -verify <file> or sign -genkey")
	}
	if *verify {
		return verifyFile(flag.Arg(0), *pub)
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
	sig, err := k.Sign(nil, data, &mldsa.Options{Context: update.Context})
	if err != nil {
		return err
	}
	return os.WriteFile(file+".sig", []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644)
}

func verifyFile(file, pubPath string) error {
	pb, err := os.ReadFile(pubPath)
	if err != nil {
		return err
	}
	pub, err := update.ParsePublicKey(pb)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	sb, err := os.ReadFile(file + ".sig")
	if err != nil {
		return err
	}
	sig, err := update.ParseSignature(sb)
	if err != nil {
		return err
	}
	if err := update.Verify(pub, data, sig); err != nil {
		return fmt.Errorf("%s.sig does not verify against %s: %w", file, pubPath, err)
	}
	fmt.Printf("%s.sig verifies against %s\n", file, pubPath)
	return nil
}
