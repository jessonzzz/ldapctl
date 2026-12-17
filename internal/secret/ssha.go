// Package secret implements the password hashing used in the directory.
package secret

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

// Prefix marks a salted SHA-1 hash inside the userPassword attribute.
const Prefix = "{SSHA}"

const saltLen = 4

// Hash returns an SSHA hash of plain. A value that already carries the
// {SSHA} prefix is returned unchanged so repeated runs stay idempotent.
func Hash(plain string) (string, error) {
	if plain == "" {
		return "", fmt.Errorf("password must not be empty")
	}
	if strings.HasPrefix(plain, Prefix) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(plain, Prefix))
		if err != nil || len(raw) <= sha1.Size {
			return "", fmt.Errorf("value starts with %s but is not a valid SSHA hash", Prefix)
		}
		return plain, nil
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("read random salt: %w", err)
	}

	digest := sha1.Sum(append([]byte(plain), salt...))
	blob := append(digest[:], salt...)

	return Prefix + base64.StdEncoding.EncodeToString(blob), nil
}

// IsHashed reports whether value already looks like an SSHA hash.
func IsHashed(value string) bool {
	return strings.HasPrefix(value, Prefix)
}

// Verify reports whether plain matches an SSHA hash produced by Hash.
func Verify(plain, hashed string) bool {
	if !strings.HasPrefix(hashed, Prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hashed, Prefix))
	if err != nil || len(raw) <= sha1.Size {
		return false
	}
	digest, salt := raw[:sha1.Size], raw[sha1.Size:]
	sum := sha1.Sum(append([]byte(plain), salt...))
	if len(sum) != len(digest) {
		return false
	}
	return subtle.ConstantTimeCompare(sum[:], digest) == 1
}
