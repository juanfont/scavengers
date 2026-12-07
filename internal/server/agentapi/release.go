package agentapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/update"
	"github.com/juanfont/scavengers/internal/version"
	"github.com/rs/zerolog/log"
)

// Release is the scav the server carries for agents to update to.
type Release struct {
	Version string
	// SHA256 is the hex SHA-256 of Data.
	SHA256 string
	Data   []byte
	// Sig is the .sig file as served: the ML-DSA-87 signature, base64.
	Sig []byte
}

// NewRelease checks that sig is a well formed signature and hashes data. It
// does not verify the signature: the agent does, with its own key.
func NewRelease(ver string, data, sig []byte) (*Release, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("scav %s is empty", ver)
	}
	if _, err := update.ParseSignature(sig); err != nil {
		return nil, fmt.Errorf("scav %s: %w", ver, err)
	}
	sum := sha256.Sum256(data)
	return &Release{Version: ver, SHA256: hex.EncodeToString(sum[:]), Data: data, Sig: sig}, nil
}

// CarriedRelease is the scav this build carries, or file and file.sig in
// its place when file is set, which is for tests. Its version is read from
// the carried bytes, and it is offered only when that is this server's own
// version. It is nil when there is none, and agents are then never asked to
// update.
func CarriedRelease(file string) (*Release, error) {
	if file != "" {
		log.Warn().Str("file", file).Msg("Serving agents the scav in this file and its .sig instead of the one this build carries. --agent-release is for tests only")
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		sig, err := os.ReadFile(file + ".sig")
		if err != nil {
			return nil, err
		}
		return carried(data, sig)
	}
	f, ok := bundle.Scav()
	if !ok {
		return nil, nil
	}
	if bundle.ScavSig == "" {
		log.Warn().Msg("This build carries scav without a signature, agents are not updated")
		return nil, nil
	}
	return carried(f.Data, []byte(bundle.ScavSig))
}

// carried is the release of data and sig, or nil, logged, when the version
// built into data is not this server's.
func carried(data, sig []byte) (*Release, error) {
	own := version.String()
	built, err := update.EmbeddedVersion(data)
	if err != nil {
		log.Warn().Err(err).Str("server", own).Msg("The carried scav has no version it was built with, so it is not offered")
		return nil, nil
	}
	if built != own {
		log.Warn().Str("scav", built).Str("server", own).Msg("The carried scav is not this server's version, so it is not offered")
		return nil, nil
	}
	return NewRelease(built, data, sig)
}
