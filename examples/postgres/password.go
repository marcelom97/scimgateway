package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// passwordRounds is what OWASP recommends for PBKDF2 with SHA-256
var passwordRounds = 600_000

func hash(password string) (string, error) {
	salt := []byte(rand.Text())
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordRounds, sha256.Size)
	return fmt.Sprintf("%d$%s$%s", passwordRounds, salt, base64.RawStdEncoding.EncodeToString(key)), err
}

func matches(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 {
		return false
	}
	rounds, _ := strconv.Atoi(parts[0])
	want, _ := base64.RawStdEncoding.DecodeString(parts[2])
	key, err := pbkdf2.Key(sha256.New, password, []byte(parts[1]), max(rounds, 1), sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(key, want) == 1
}
