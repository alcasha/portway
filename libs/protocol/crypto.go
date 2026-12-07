package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypt handles payload encryption based on the selected algorithm identifier.
func Encrypt(algo EncryptionAlgorithm, key, plaintext []byte) ([]byte, error) {
	switch algo {
	case EncryptionAES256GCM:
		return encryptAESGCM(key, plaintext)
	case EncryptionChaCha20Poly1305:
		return encryptChaCha20(key, plaintext)
	default:
		return nil, errors.New("unsupported encryption algorithm")
	}
}

// Decrypt handles payload decryption based on the selected algorithm identifier.
func Decrypt(algo EncryptionAlgorithm, key, ciphertext []byte) ([]byte, error) {
	switch algo {
	case EncryptionAES256GCM:
		return decryptAESGCM(key, ciphertext)
	case EncryptionChaCha20Poly1305:
		return decryptChaCha20(key, ciphertext)
	default:
		return nil, errors.New("unsupported encryption algorithm")
	}
}

// --- AES-256-GCM Implementation ---

func encryptAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Pass nil for additional data since it's handled in your header
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, actualCiphertext, nil)
}

// --- ChaCha20-Poly1305 Implementation ---

func encryptChaCha20(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptChaCha20(key, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aead.Open(nil, nonce, actualCiphertext, nil)
}
