//go:build !go1.27

// Package mldsakey adapts crypto/mldsa (FIPS 204) to the JOSE algorithm names
// of RFC 9964. The standard library has ML-DSA from Go 1.27 on; built with an
// older Go, the package reports no algorithms and refuses to generate a key.
package mldsakey

import (
	"crypto"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
)

// Algorithms lists the ML-DSA signature algorithms this build supports,
// smallest keys and signatures first. It is empty before Go 1.27.
func Algorithms() []jose.SignatureAlgorithm { return nil }

// Generate creates a private key for alg.
func Generate(alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	return nil, fmt.Errorf("%s needs Go 1.27 or later", alg)
}

// AlgorithmOf returns the algorithm an ML-DSA private key signs with, and
// false for any other key.
func AlgorithmOf(crypto.Signer) (jose.SignatureAlgorithm, bool) {
	return "", false
}
