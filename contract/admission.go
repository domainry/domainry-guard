package contract

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
)

var (
	ErrAdmissionTokenMalformed       = errors.New("AdmissionToken is malformed")
	ErrAdmissionSignatureInvalid     = errors.New("AdmissionToken signature is invalid")
	ErrAdmissionClaimsInvalid        = errors.New("AdmissionToken claims are invalid")
	ErrAdmissionPublicKeyInvalid     = errors.New("Guard public key is invalid")
	ErrAdmissionMessageFactsMismatch = errors.New("AdmissionToken is bound to different message facts")
)

type UnknownAdmissionPublicKeyError struct {
	KeyID string
}

func (e *UnknownAdmissionPublicKeyError) Error() string {
	return "Guard public key is unknown: " + e.KeyID
}

type AdmissionExpectation struct {
	TenantID             string
	OrganizationID       string
	UserID               string
	RoleKey              string
	DeviceID             string
	Source               MessageSource
	SessionID            string
	ConversationRevision string
	MessageID            string
	MessageDigest        string
	AttachmentDigest     string
	ContextDigest        string
}

type AdmissionVerifier struct {
	mu           sync.RWMutex
	currentKeyID string
	publicKeys   map[string]ed25519.PublicKey
}

func NewAdmissionVerifier(current CurrentKeyResponse) (*AdmissionVerifier, error) {
	verifier := &AdmissionVerifier{
		currentKeyID: strings.TrimSpace(current.KeyID),
		publicKeys:   make(map[string]ed25519.PublicKey),
	}
	if err := verifier.AddKey(current); err != nil {
		return nil, err
	}
	return verifier, nil
}

func (verifier *AdmissionVerifier) KeyID() string {
	if verifier == nil {
		return ""
	}
	verifier.mu.RLock()
	defer verifier.mu.RUnlock()
	return verifier.currentKeyID
}

func (verifier *AdmissionVerifier) AddKey(key CurrentKeyResponse) error {
	if verifier == nil {
		return ErrAdmissionPublicKeyInvalid
	}
	keyID := strings.TrimSpace(key.KeyID)
	if key.Algorithm != "Ed25519" || keyID == "" {
		return ErrAdmissionPublicKeyInvalid
	}
	encoded := strings.TrimSpace(key.PublicKey)
	publicKey, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return ErrAdmissionPublicKeyInvalid
	}
	digest := sha256.Sum256(publicKey)
	if hex.EncodeToString(digest[:8]) != keyID {
		return ErrAdmissionPublicKeyInvalid
	}
	verifier.mu.Lock()
	defer verifier.mu.Unlock()
	verifier.publicKeys[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	return nil
}

func (verifier *AdmissionVerifier) Verify(token string, expected AdmissionExpectation, nowMillis int64) (AdmissionClaims, error) {
	claims, err := verifier.VerifyClaims(token, nowMillis)
	if err != nil {
		return AdmissionClaims{}, err
	}
	if claims.TenantID != expected.TenantID ||
		claims.OrganizationID != expected.OrganizationID ||
		claims.UserID != expected.UserID ||
		claims.RoleKey != expected.RoleKey ||
		claims.DeviceID != expected.DeviceID ||
		claims.Source != expected.Source ||
		claims.SessionID != expected.SessionID ||
		claims.ConversationRevision != expected.ConversationRevision ||
		claims.MessageID != expected.MessageID ||
		claims.MessageDigest != expected.MessageDigest ||
		claims.AttachmentDigest != expected.AttachmentDigest ||
		claims.ContextDigest != expected.ContextDigest {
		return AdmissionClaims{}, ErrAdmissionMessageFactsMismatch
	}
	return claims, nil
}

func (verifier *AdmissionVerifier) VerifyClaims(token string, nowMillis int64) (AdmissionClaims, error) {
	if verifier == nil {
		return AdmissionClaims{}, ErrAdmissionPublicKeyInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return AdmissionClaims{}, ErrAdmissionTokenMalformed
	}
	keyID, payload := parts[0], parts[1]
	verifier.mu.RLock()
	publicKey, ok := verifier.publicKeys[keyID]
	if ok {
		publicKey = append(ed25519.PublicKey(nil), publicKey...)
	}
	verifier.mu.RUnlock()
	if !ok {
		return AdmissionClaims{}, &UnknownAdmissionPublicKeyError{KeyID: keyID}
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return AdmissionClaims{}, ErrAdmissionTokenMalformed
	}
	if !ed25519.Verify(publicKey, []byte(keyID+"."+payload), signature) {
		return AdmissionClaims{}, ErrAdmissionSignatureInvalid
	}
	encoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return AdmissionClaims{}, ErrAdmissionTokenMalformed
	}
	var claims AdmissionClaims
	if err = json.Unmarshal(encoded, &claims); err != nil {
		return AdmissionClaims{}, ErrAdmissionTokenMalformed
	}
	if err = validateAdmissionClaims(claims, nowMillis); err != nil {
		return AdmissionClaims{}, err
	}
	return claims, nil
}

func validateAdmissionClaims(claims AdmissionClaims, nowMillis int64) error {
	invalid := func(reason string) error {
		return fmt.Errorf("%w: %s", ErrAdmissionClaimsInvalid, reason)
	}
	if claims.ContractVersion != Version {
		return invalid("contract version does not match")
	}
	if claims.Verdict != VerdictAllow && claims.Verdict != VerdictSanitize {
		return invalid("verdict does not admit the message")
	}
	if !claims.AdmissionKind.Valid() {
		return invalid("admission kind is invalid")
	}
	if claims.AdmissionKind == AdmissionAutomatic && claims.ReviewID != "" {
		return invalid("automatic admission has a review id")
	}
	if claims.AdmissionKind == AdmissionHumanReview && strings.TrimSpace(claims.ReviewID) == "" {
		return invalid("human review admission is missing its review id")
	}
	if claims.ExpiresAt <= nowMillis {
		return invalid("token is expired")
	}
	futureLimit := nowMillis + 60_000
	if nowMillis > math.MaxInt64-60_000 {
		futureLimit = math.MaxInt64
	}
	if claims.IssuedAt > futureLimit {
		return invalid("issued_at is in the future")
	}
	for name, value := range map[string]string{
		"decision_id": claims.DecisionID, "tenant_id": claims.TenantID,
		"user_id": claims.UserID, "role_key": claims.RoleKey,
		"session_id": claims.SessionID, "conversation_revision": claims.ConversationRevision,
		"message_id": claims.MessageID, "policy_revision": claims.PolicyRevision,
		"detector_release": claims.DetectorRelease, "nonce": claims.Nonce,
	} {
		if err := validateIdentity(name, value); err != nil {
			return invalid(err.Error())
		}
	}
	if !claims.Source.Valid() {
		return invalid("source is invalid")
	}
	for name, value := range map[string]string{
		"message_digest": claims.MessageDigest, "attachment_digest": claims.AttachmentDigest,
		"context_digest": claims.ContextDigest,
	} {
		if !validDigest(value) {
			return invalid(name + " is invalid")
		}
	}
	return nil
}
