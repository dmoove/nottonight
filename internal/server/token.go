package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

// bearer comes before the token in the Authorization header.
const bearer = "Bearer "

// tokenHash is the hash of a token. The server keeps only the hash, so printing
// the server or its memory does not reveal the token.
type tokenHash [sha256.Size]byte

// newToken returns a random token with at least 128 bits and its hash.
func newToken() (string, tokenHash) {
	token := rand.Text()
	return token, sha256.Sum256([]byte(token))
}

// matches reports whether the values of the Authorization header contain exactly
// the token. It rejects several headers: proxy and server could each look at a
// different one.
//
// Comparing hashes in constant time reveals neither content nor length of the
// token through the time that it takes.
func (h tokenHash) matches(authorization []string) bool {
	if len(authorization) != 1 {
		return false
	}
	token, found := strings.CutPrefix(authorization[0], bearer)
	if !found {
		return false
	}
	given := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(given[:], h[:]) == 1
}
