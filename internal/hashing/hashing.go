// Package hashing implements digest, password-hashing and secret-generation
// helpers used by `axror hashing`.
package hashing

import (
	"crypto/md5" //nolint:gosec // offered for legacy checksums only
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // offered for legacy checksums only
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Algorithm names.
const (
	MD5    = "md5"
	SHA1   = "sha1"
	SHA256 = "sha256"
	SHA512 = "sha512"
	Bcrypt = "bcrypt"
	Argon2 = "argon2"
)

// DefaultBcryptCost is used by HashText for bcrypt.
var DefaultBcryptCost = 12

// Argon2Params configures argon2id hashing (OWASP recommended defaults).
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2 holds the parameters used by HashText.
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32}

var digests = map[string]func() hash.Hash{
	MD5:    md5.New,  //nolint:gosec
	SHA1:   sha1.New, //nolint:gosec
	SHA256: sha256.New,
	SHA512: sha512.New,
}

// ErrUnknownAlgorithm is returned for unsupported algorithm names.
var ErrUnknownAlgorithm = errors.New("unknown algorithm")

// DigestAlgorithms lists the algorithms usable for files and checksums.
func DigestAlgorithms() []string {
	out := make([]string, 0, len(digests))
	for k := range digests {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TextAlgorithms lists every algorithm usable with HashText.
func TextAlgorithms() []string {
	return append(DigestAlgorithms(), Argon2, Bcrypt)
}

func newDigest(algo string) (hash.Hash, error) {
	f, ok := digests[strings.ToLower(algo)]
	if !ok {
		return nil, fmt.Errorf("%w %q (supported: %s)", ErrUnknownAlgorithm, algo, strings.Join(DigestAlgorithms(), ", "))
	}
	return f(), nil
}

// HashText hashes text with algo. Digests are returned as lowercase hex,
// bcrypt in its modular-crypt form and argon2 as a PHC string
// ($argon2id$v=19$m=...,t=...,p=...$salt$hash).
func HashText(algo, text string) (string, error) {
	switch strings.ToLower(algo) {
	case Bcrypt:
		if len(text) > 72 {
			return "", errors.New("bcrypt input must be at most 72 bytes")
		}
		b, err := bcrypt.GenerateFromPassword([]byte(text), DefaultBcryptCost)
		return string(b), err
	case Argon2, "argon2id":
		return HashArgon2(text, DefaultArgon2)
	}
	h, err := newDigest(algo)
	if err != nil {
		return "", fmt.Errorf("%w %q (supported: %s)", ErrUnknownAlgorithm, algo, strings.Join(TextAlgorithms(), ", "))
	}
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashReader computes a hex digest of r.
func HashReader(algo string, r io.Reader) (string, error) {
	h, err := newDigest(algo)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashFile computes a hex digest of the file at path, streaming its content.
func HashFile(algo, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s is a directory", path)
	}
	return HashReader(algo, f)
}

// HashArgon2 returns an argon2id PHC string for password.
func HashArgon2(password string, p Argon2Params) (string, error) {
	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyArgon2 checks password against an argon2id PHC string.
func VerifyArgon2(encoded, password string) (bool, error) {
	parts := strings.Split(encoded, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, fmt.Errorf("invalid argon2 version: %w", err)
	}
	if version != argon2.Version {
		return false, fmt.Errorf("unsupported argon2 version %d", version)
	}
	var p Argon2Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Iterations, &p.Parallelism); err != nil {
		return false, fmt.Errorf("invalid argon2 parameters: %w", err)
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("invalid argon2 salt: %w", err)
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("invalid argon2 hash: %w", err)
	}
	got := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// Verification describes the outcome of Verify.
type Verification struct {
	Match  bool   `json:"match"`
	Method string `json:"method"`
	// Source is "text" or "file" for checksum verification.
	Source string `json:"source,omitempty"`
}

// DetectAlgorithm guesses the algorithm that produced hash.
func DetectAlgorithm(h string) string {
	switch {
	case strings.HasPrefix(h, "$2a$"), strings.HasPrefix(h, "$2b$"), strings.HasPrefix(h, "$2y$"):
		return Bcrypt
	case strings.HasPrefix(h, "$argon2id$"):
		return Argon2
	}
	if _, err := hex.DecodeString(h); err == nil {
		switch len(h) {
		case 32:
			return MD5
		case 40:
			return SHA1
		case 64:
			return SHA256
		case 128:
			return SHA512
		}
	}
	return ""
}

// Verify checks input against hash. bcrypt and argon2 hashes are verified as
// passwords; hex digests are compared against the checksum of the file at
// input when it exists, otherwise against the digest of the text itself.
func Verify(h, input string) (Verification, error) {
	h = strings.TrimSpace(h)
	algo := DetectAlgorithm(strings.ToLower(h))
	switch algo {
	case "":
		return Verification{}, errors.New("unrecognised hash format (expected bcrypt, argon2id or md5/sha1/sha256/sha512 hex)")
	case Bcrypt:
		err := bcrypt.CompareHashAndPassword([]byte(h), []byte(input))
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return Verification{Method: Bcrypt}, nil
		}
		return Verification{Match: err == nil, Method: Bcrypt}, err
	case Argon2:
		ok, err := VerifyArgon2(h, input)
		return Verification{Match: ok, Method: Argon2}, err
	}
	var (
		sum    string
		err    error
		source = "text"
	)
	if st, statErr := os.Stat(input); statErr == nil && st.Mode().IsRegular() {
		source = "file"
		sum, err = HashFile(algo, input)
	} else {
		sum, err = HashText(algo, input)
	}
	if err != nil {
		return Verification{}, err
	}
	match := subtle.ConstantTimeCompare([]byte(sum), []byte(strings.ToLower(h))) == 1
	return Verification{Match: match, Method: algo, Source: source}, nil
}
