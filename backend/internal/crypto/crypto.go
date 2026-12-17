package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKB = 32 * 1024 // 32 MiB: tuned for 1 GB RAM micro VMs while keeping strong work factor
	argonTime     = 2
	argonThreads  = 2
	argonKeyLen   = 32

	pqPubPrefix = "pqv-pqpub1:"
	pqSecPrefix = "pqv-pqsec1:"
	pqHKDFInfo  = "pqvault-hybrid-x25519-mlkem768-v1"
	pqAlgName   = "X25519-ML-KEM-768-HKDF-SHA256-AES-256-GCM"
)

// HybridKeypair represents a combined X25519 + ML-KEM-768 post-quantum keypair.
type HybridKeypair struct {
	PublicKey string `json:"public_key"`
	SecretKey string `json:"secret_key"`
	Algorithm string `json:"algorithm"`
}

// HybridEnvelope holds a post-quantum hybrid encrypted payload.
type HybridEnvelope struct {
	Version            int    `json:"version"`
	Algorithm          string `json:"algorithm"`
	EphemeralX25519Pub string `json:"ephemeral_x25519_pub"`
	MLKEMCiphertext    string `json:"mlkem768_ciphertext"`
	Salt               string `json:"salt"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

// GenerateRandomBytes returns n cryptographically random bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// NewUUID returns a random UUIDv4 string without external dependencies.
func NewUUID() (string, error) {
	b, err := GenerateRandomBytes(16)
	if err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// EncryptAESGCM encrypts plaintext with AES-256-GCM and binds associated data (AAD).
func EncryptAESGCM(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	if len(key) != 32 {
		return nil, nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = GenerateRandomBytes(gcm.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return nonce, ciphertext, nil
}

// DecryptAESGCM decrypts AES-256-GCM ciphertext and verifies associated data (AAD).
func DecryptAESGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid AES-GCM nonce length")
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// HashPassword hashes a user password with Argon2id and a 16-byte random salt.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt, err := GenerateRandomBytes(16)
	if err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKB, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemoryKB,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword compares a plaintext password against an Argon2id PHC string in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var mem uint32
	var timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false, fmt.Errorf("parse argon2 params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	computed := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

// GenerateToken generates a prefixed bearer token and its SHA-256 hex digest.
func GenerateToken(prefix string) (plaintext string, hashHex string, displayPrefix string, err error) {
	raw, err := GenerateRandomBytes(32)
	if err != nil {
		return "", "", "", err
	}
	plaintext = prefix + base64.RawURLEncoding.EncodeToString(raw)
	hashHex = HashToken(plaintext)
	if len(plaintext) >= 12 {
		displayPrefix = plaintext[:12]
	} else {
		displayPrefix = plaintext
	}
	return plaintext, hashHex, displayPrefix, nil
}

// HashToken returns the SHA-256 hex digest of a bearer token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateHybridKeypair creates a combined X25519 + ML-KEM-768 post-quantum keypair.
func GenerateHybridKeypair() (*HybridKeypair, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	pqDk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ml-kem-768 key: %w", err)
	}

	xPub := xPriv.PublicKey().Bytes()         // 32 bytes
	pqPub := pqDk.EncapsulationKey().Bytes()  // 1184 bytes
	pubBuf := make([]byte, 0, len(xPub)+len(pqPub))
	pubBuf = append(pubBuf, xPub...)
	pubBuf = append(pubBuf, pqPub...)

	xPrivBytes := xPriv.Bytes() // 32 bytes
	pqSeed := pqDk.Bytes()      // 64 bytes
	secBuf := make([]byte, 0, len(xPrivBytes)+len(pqSeed))
	secBuf = append(secBuf, xPrivBytes...)
	secBuf = append(secBuf, pqSeed...)

	return &HybridKeypair{
		PublicKey: pqPubPrefix + base64.RawURLEncoding.EncodeToString(pubBuf),
		SecretKey: pqSecPrefix + base64.RawURLEncoding.EncodeToString(secBuf),
		Algorithm: pqAlgName,
	}, nil
}

// HybridSeal encrypts plaintext using hybrid X25519 ECDH + NIST FIPS 203 ML-KEM-768 + HKDF-SHA256 + AES-256-GCM.
func HybridSeal(pubEncoded string, plaintext, aad []byte) (*HybridEnvelope, error) {
	if !strings.HasPrefix(pubEncoded, pqPubPrefix) {
		return nil, errors.New("invalid PQ public key prefix (expected pqv-pqpub1:)")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(pubEncoded, pqPubPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode PQ public key: %w", err)
	}
	if len(raw) != 32+mlkem.EncapsulationKeySize768 {
		return nil, fmt.Errorf("unexpected PQ public key length: %d", len(raw))
	}

	xRecipientPub, err := ecdh.X25519().NewPublicKey(raw[:32])
	if err != nil {
		return nil, fmt.Errorf("parse X25519 public key: %w", err)
	}
	pqEk, err := mlkem.NewEncapsulationKey768(raw[32:])
	if err != nil {
		return nil, fmt.Errorf("parse ML-KEM-768 encapsulation key: %w", err)
	}

	xEphemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := xEphemeral.ECDH(xRecipientPub)
	if err != nil {
		return nil, err
	}
	pqShared, pqCiphertext := pqEk.Encapsulate()

	salt, err := GenerateRandomBytes(32)
	if err != nil {
		return nil, err
	}
	ikm := make([]byte, 0, len(xShared)+len(pqShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, pqShared...)

	symKey, err := hkdf.Key(sha256.New, ikm, salt, pqHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive hybrid key: %w", err)
	}

	nonce, ct, err := EncryptAESGCM(symKey, plaintext, aad)
	if err != nil {
		return nil, err
	}

	return &HybridEnvelope{
		Version:            1,
		Algorithm:          pqAlgName,
		EphemeralX25519Pub: base64.RawURLEncoding.EncodeToString(xEphemeral.PublicKey().Bytes()),
		MLKEMCiphertext:    base64.RawURLEncoding.EncodeToString(pqCiphertext),
		Salt:               base64.RawURLEncoding.EncodeToString(salt),
		Nonce:              base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext:         base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// HybridOpen decrypts a HybridEnvelope using a combined X25519 + ML-KEM-768 secret key.
func HybridOpen(secEncoded string, env *HybridEnvelope, aad []byte) ([]byte, error) {
	if env == nil || env.Version != 1 {
		return nil, errors.New("unsupported hybrid envelope version")
	}
	if !strings.HasPrefix(secEncoded, pqSecPrefix) {
		return nil, errors.New("invalid PQ secret key prefix (expected pqv-pqsec1:)")
	}
	rawSec, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(secEncoded, pqSecPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode PQ secret key: %w", err)
	}
	if len(rawSec) != 32+mlkem.SeedSize {
		return nil, fmt.Errorf("unexpected PQ secret key length: %d", len(rawSec))
	}

	xPriv, err := ecdh.X25519().NewPrivateKey(rawSec[:32])
	if err != nil {
		return nil, fmt.Errorf("parse X25519 private key: %w", err)
	}
	pqDk, err := mlkem.NewDecapsulationKey768(rawSec[32:])
	if err != nil {
		return nil, fmt.Errorf("parse ML-KEM-768 seed: %w", err)
	}

	ephBytes, err := base64.RawURLEncoding.DecodeString(env.EphemeralX25519Pub)
	if err != nil {
		return nil, err
	}
	xEphPub, err := ecdh.X25519().NewPublicKey(ephBytes)
	if err != nil {
		return nil, err
	}
	xShared, err := xPriv.ECDH(xEphPub)
	if err != nil {
		return nil, err
	}

	pqCT, err := base64.RawURLEncoding.DecodeString(env.MLKEMCiphertext)
	if err != nil {
		return nil, err
	}
	pqShared, err := pqDk.Decapsulate(pqCT)
	if err != nil {
		return nil, fmt.Errorf("ml-kem-768 decapsulate: %w", err)
	}

	salt, err := base64.RawURLEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}

	ikm := make([]byte, 0, len(xShared)+len(pqShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, pqShared...)
	symKey, err := hkdf.Key(sha256.New, ikm, salt, pqHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive hybrid key: %w", err)
	}

	return DecryptAESGCM(symKey, nonce, ct, aad)
}
