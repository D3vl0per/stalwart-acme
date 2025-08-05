package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/go-jose/go-jose/v3"
	"golang.org/x/crypto/acme"
)

type AccountKey struct {
	PrivateKey *ecdsa.PrivateKey
	JWK        jose.JSONWebKey
	Thumbprint string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run ./... <base64url-encoded-key>")
		fmt.Println("Example: go run ./... MIG...")
		os.Exit(1)
	}

	encodedKey := os.Args[1]

	keyBytes, err := base64.RawURLEncoding.DecodeString(encodedKey)
	if err != nil {
		log.Fatalf("Failed to decode base64url key: %v", err)
	}

	privateKeyInterface, err := x509.ParsePKCS8PrivateKey(keyBytes)
	if err != nil {
		log.Fatalf("Failed to parse PKCS8 private key: %v", err)
	}

	ecdsaKey, ok := privateKeyInterface.(*ecdsa.PrivateKey)
	if !ok {
		log.Fatalf("Key is not an ECDSA private key")
	}

	jwk := jose.JSONWebKey{
			Key:       &ecdsaKey.PublicKey,
			KeyID:     "",
			Use:       "sig",
			Algorithm: "ES256",
	}

	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		log.Fatalf("Failed to generate thumbprint: %v", err)
	}

	fmt.Println("=== ACME Account Key Information ===")
	fmt.Printf("Account Thumbprint (ID): %s\n", base64.RawURLEncoding.EncodeToString(thumbprint))

	client := &acme.Client{
		Key:          ecdsaKey,
		DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
	}
	account, err := client.GetReg(context.Background(), "")
	if err != nil {
		log.Printf("Could not retrieve account: %v", err)
	} else {
		accountURL := account.URI
		if accountURL != "" {
			parts := strings.Split(accountURL, "/")
			if len(parts) > 0 {
				accountNumber := parts[len(parts)-1]
				fmt.Printf("Numeric Account Number: %s\n", accountNumber)
				fmt.Printf("Account URL: %s\n", accountURL)
			}
		}
	}
}
