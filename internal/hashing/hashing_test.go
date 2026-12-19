package hashing

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func init() { DefaultBcryptCost = 4 } // keep tests fast

func TestHashTextDigests(t *testing.T) {
	cases := []struct{ algo, in, want string }{
		{MD5, "hello", "5d41402abc4b2a76b9719d911017c592"},
		{SHA1, "hello", "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"},
		{SHA256, "hello", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
		{SHA512, "hello", "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"},
		{"SHA256", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	}
	for _, c := range cases {
		got, err := HashText(c.algo, c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.algo, err)
		}
		if got != c.want {
			t.Errorf("%s(%q) = %s, want %s", c.algo, c.in, got, c.want)
		}
	}
}

func TestHashTextUnknown(t *testing.T) {
	if _, err := HashText("crc32", "x"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("expected ErrUnknownAlgorithm, got %v", err)
	}
}

func TestBcryptRoundTrip(t *testing.T) {
	h, err := HashText(Bcrypt, "s3cret!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$2a$") {
		t.Fatalf("unexpected bcrypt prefix %q", h)
	}
	v, err := Verify(h, "s3cret!")
	if err != nil || !v.Match || v.Method != Bcrypt {
		t.Fatalf("verify: %+v %v", v, err)
	}
	v, err = Verify(h, "wrong")
	if err != nil || v.Match {
		t.Fatalf("expected mismatch without error: %+v %v", v, err)
	}
}

func TestBcryptTooLong(t *testing.T) {
	if _, err := HashText(Bcrypt, strings.Repeat("a", 73)); err == nil {
		t.Fatal("expected error for >72 bytes")
	}
}

func TestArgon2RoundTrip(t *testing.T) {
	p := Argon2Params{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	h, err := HashArgon2("pa55word", p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("unexpected format %q", h)
	}
	if v, err := Verify(h, "pa55word"); err != nil || !v.Match || v.Method != Argon2 {
		t.Fatalf("verify: %+v %v", v, err)
	}
	if v, err := Verify(h, "nope"); err != nil || v.Match {
		t.Fatalf("expected mismatch: %+v %v", v, err)
	}
	h2, _ := HashArgon2("pa55word", p)
	if h == h2 {
		t.Fatal("salts must differ between hashes")
	}
}

func TestArgon2DefaultViaHashText(t *testing.T) {
	h, err := HashText(Argon2, "x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected %q", h)
	}
}

func TestVerifyArgon2Malformed(t *testing.T) {
	for _, h := range []string{"$argon2id$v=19$m=1,t=1$salt", "$argon2i$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA", "$argon2id$v=18$m=1,t=1,p=1$c2FsdA$aGFzaA", "$argon2id$v=19$m=1,t=1,p=1$!!$aGFzaA"} {
		if _, err := VerifyArgon2(h, "x"); err == nil {
			t.Errorf("expected error for %q", h)
		}
	}
}

func TestHashFileAndVerify(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "data.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := HashFile(SHA256, p)
	if err != nil {
		t.Fatal(err)
	}
	if sum != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("sum %s", sum)
	}
	v, err := Verify(strings.ToUpper(sum), p)
	if err != nil || !v.Match || v.Source != "file" || v.Method != SHA256 {
		t.Fatalf("verify file: %+v %v", v, err)
	}
	v, err = Verify("5d41402abc4b2a76b9719d911017c592", "hello")
	if err != nil || !v.Match || v.Source != "text" || v.Method != MD5 {
		t.Fatalf("verify text: %+v %v", v, err)
	}
	if _, err := HashFile(SHA256, dir); err == nil {
		t.Fatal("expected error for directory")
	}
	if _, err := HashFile(Bcrypt, p); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("bcrypt must not be a file algorithm: %v", err)
	}
	if _, err := HashFile(SHA256, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestVerifyUnknownFormat(t *testing.T) {
	if _, err := Verify("not-a-hash", "x"); err == nil {
		t.Fatal("expected error")
	}
}

func TestDetectAlgorithm(t *testing.T) {
	cases := map[string]string{
		"$2b$10$abc":             Bcrypt,
		"$argon2id$v=19$...":     Argon2,
		strings.Repeat("a", 32):  MD5,
		strings.Repeat("a", 40):  SHA1,
		strings.Repeat("a", 64):  SHA256,
		strings.Repeat("a", 128): SHA512,
		strings.Repeat("z", 64):  "",
		"abc":                    "",
	}
	for in, want := range cases {
		if got := DetectAlgorithm(in); got != want {
			t.Errorf("DetectAlgorithm(%q)=%q want %q", in, got, want)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := GeneratePassword(24, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 24 {
			t.Fatalf("length %d", len(p))
		}
		for _, cls := range []string{Lower, Upper, Digits, Symbols} {
			if !strings.ContainsAny(p, cls) {
				t.Fatalf("%q missing class %q", p, cls)
			}
		}
		if seen[p] {
			t.Fatalf("duplicate password %q", p)
		}
		seen[p] = true
	}
	p, err := GeneratePassword(32, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(p, Symbols) {
		t.Fatalf("symbols present without --symbols: %q", p)
	}
	if strings.ContainsAny(p, "0O1lI") {
		t.Fatalf("ambiguous characters present: %q", p)
	}
	if _, err := GeneratePassword(4, false); err == nil {
		t.Fatal("expected error for short length")
	}
}

func TestGenerateToken(t *testing.T) {
	tok, err := GenerateToken(16)
	if err != nil || len(tok) != 32 || DetectAlgorithm(tok) != MD5 {
		t.Fatalf("token %q err %v", tok, err)
	}
	if _, err := GenerateToken(0); err == nil {
		t.Fatal("expected error")
	}
}
