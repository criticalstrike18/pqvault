package crypto

import (
	"bytes"
	"testing"
)

func TestAESGCMRoundTripAndAADTamping(t *testing.T) {
	key, err := GenerateRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("proj-1:production:DATABASE_URL:v1")
	plaintext := []byte("postgres://user:pass@127.0.0.1:5432/db")

	nonce, ct, err := EncryptAESGCM(key, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}

	got, err := DecryptAESGCM(key, nonce, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}

	if _, err := DecryptAESGCM(key, nonce, ct, []byte("proj-1:staging:DATABASE_URL:v1")); err == nil {
		t.Fatal("expected AAD mismatch to fail authentication")
	}
}

func TestArgon2idPasswordVerify(t *testing.T) {
	hash, err := HashPassword("super-secret-pass-2026")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyPassword("super-secret-pass-2026", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, got ok=%v err=%v", ok, err)
	}
	bad, err := VerifyPassword("wrong-password", hash)
	if err != nil || bad {
		t.Fatalf("expected wrong password rejection, got bad=%v err=%v", bad, err)
	}
}

func TestHybridPostQuantumSealAndOpen(t *testing.T) {
	kp, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("pqvault-backup:zodiacsutra:production")
	payload := []byte(`{"SESSION_SECRET":"abc123","RAZORPAY_KEY_SECRET":"rzp_test_xyz"}`)

	env, err := HybridSeal(kp.PublicKey, payload, aad)
	if err != nil {
		t.Fatal(err)
	}

	got, err := HybridOpen(kp.SecretKey, env, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	if _, err := HybridOpen(kp.SecretKey, env, []byte("wrong-aad")); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}
}
