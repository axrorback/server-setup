package hashing

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
)

// Character classes used by GeneratePassword.
const (
	Lower   = "abcdefghijkmnopqrstuvwxyz"
	Upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	Digits  = "23456789"
	Symbols = "!@#$%^&*()-_=+[]{}<>?.,:;~"
)

// MinPasswordLength is the shortest password GeneratePassword produces.
const MinPasswordLength = 8

// GeneratePassword returns a cryptographically secure random password.
// Visually ambiguous characters (0/O, 1/l/I) are excluded. The result always
// contains at least one character of each enabled class.
func GeneratePassword(length int, symbols bool) (string, error) {
	if length < MinPasswordLength {
		return "", errors.New("password length must be at least 8")
	}
	if length > 4096 {
		return "", errors.New("password length must be at most 4096")
	}
	classes := []string{Lower, Upper, Digits}
	if symbols {
		classes = append(classes, Symbols)
	}
	all := strings.Join(classes, "")
	out := make([]byte, length)
	for i, cls := range classes {
		c, err := pick(cls)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	for i := len(classes); i < length; i++ {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// Fisher-Yates shuffle so required characters are not always first.
	for i := length - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

// GenerateToken returns n random bytes encoded as lowercase hex.
func GenerateToken(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("token size must be positive")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, 2*n)
	for i, v := range b {
		out[2*i], out[2*i+1] = hexd[v>>4], hexd[v&0x0f]
	}
	return string(out), nil
}

func pick(set string) (byte, error) {
	i, err := randInt(len(set))
	if err != nil {
		return 0, err
	}
	return set[i], nil
}

func randInt(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}
