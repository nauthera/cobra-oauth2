//go:build go1.27

// Package mldsakey adapts crypto/mldsa (FIPS 204) to the JOSE algorithm names
// of RFC 9964. The standard library has ML-DSA from Go 1.27 on; built with an
// older Go, the package reports no algorithms and refuses to generate a key.
package mldsakey

import (
	"crypto"
	"crypto/mldsa"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
)

// Algorithms lists the ML-DSA signature algorithms this build supports,
// smallest keys and signatures first. It is empty before Go 1.27.
func Algorithms() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87}
}

// Generate creates a private key for alg.
func Generate(alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	var params mldsa.Parameters
	switch alg {
	case jose.MLDSA44:
		params = mldsa.MLDSA44()
	case jose.MLDSA65:
		params = mldsa.MLDSA65()
	case jose.MLDSA87:
		params = mldsa.MLDSA87()
	default:
		return nil, fmt.Errorf("%s is not an ML-DSA algorithm", alg)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	return key, nil
}
