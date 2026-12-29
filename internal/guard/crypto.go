package guard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	keyBytes       = 32
	snapshotFormat = 1
	nonceBytes     = 12 // NewGCMWithRandomNonce prefixes a 96-bit nonce.
)

func keyedHash(key []byte, domain string, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	// hash.Hash.Write never returns an error.
	mac.Write([]byte(domain + "\x00"))
	mac.Write(data)
	return mac.Sum(nil)
}

func (s *Store) digest(domain string, data []byte) []byte {
	return keyedHash(s.indexKey, domain, data)
}

func (s *Store) setAuditKey(key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	s.keyID = hex.EncodeToString(keyedHash(key, "audit-key-id", nil))
	s.aead, err = cipher.NewGCMWithRandomNonce(block)
	return err
}

func (s *Store) aad(id int64, requestID string) []byte {
	return fmt.Appendf(nil, "snapshot:%d:%s:%d:%s", snapshotFormat, s.keyID, id, requestID)
}

type snapshot struct {
	RequestID           string          `json:"request_id"`
	BusinessSessionID   string          `json:"business_session_id"`
	CaptureMode         string          `json:"capture_mode"`
	Endpoint            string          `json:"endpoint"`
	Stream              bool            `json:"stream"`
	Request             json.RawMessage `json:"request"`
	CompleteForReceived bool            `json:"complete_for_received"`
	Truncated           bool            `json:"truncated"`
	MissingFields       []string        `json:"missing_fields"`
	ExternalRefs        []string        `json:"external_refs"`
	PreviousRef         string          `json:"previous_ref,omitempty"`
	Redactions          []string        `json:"redactions"`
	Output              json.RawMessage `json:"output"`
	Failure             *Failure        `json:"failure,omitempty"`
	LocalNotSent        bool            `json:"local_not_sent"`
}

func incomplete(t *Turn) bool {
	return t.Truncated || len(t.Missing) != 0
}

func manifestList(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (s *Store) seal(t *Turn, f *Failure, versionID int64) (nonce, ciphertext []byte, err error) {
	plain, err := json.Marshal(snapshot{
		RequestID: t.ID, Endpoint: t.Endpoint, Stream: t.Stream, Request: t.Request,
		BusinessSessionID: t.Key.Session, CaptureMode: "original",
		CompleteForReceived: !incomplete(t), Truncated: t.Truncated,
		MissingFields: manifestList(t.Missing), ExternalRefs: manifestList(t.Refs), PreviousRef: t.PreviousRef,
		Redactions: manifestList(t.Redactions), Output: t.Output, Failure: f, LocalNotSent: f == nil,
	})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer clear(plain)
	sealed := s.aead.Seal(nil, nil, plain, s.aad(versionID, t.ID))
	return sealed[:nonceBytes], sealed[nonceBytes:], nil
}

func (s *Store) unseal(versionID int64, requestID string, nonce, ciphertext []byte) ([]byte, error) {
	if len(nonce) != nonceBytes {
		return nil, ErrUnavailable
	}
	plain, err := s.aead.Open(nil, nil, append(nonce, ciphertext...), s.aad(versionID, requestID))
	if err != nil {
		return nil, ErrUnavailable
	}
	return plain, nil
}
