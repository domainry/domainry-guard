package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const ReviewContractVersion = "conversation-message-security-review-v1"

type AdmissionKind string

const (
	AdmissionAutomatic   AdmissionKind = "automatic"
	AdmissionHumanReview AdmissionKind = "human_review"
)

func (kind AdmissionKind) Valid() bool {
	return kind == AdmissionAutomatic || kind == AdmissionHumanReview
}

type ReviewOutcome string

const (
	ReviewApprove ReviewOutcome = "approve"
	ReviewReject  ReviewOutcome = "reject"
)

type ReviewReason string

const (
	ReviewFalsePositive       ReviewReason = "false_positive"
	ReviewBusinessException   ReviewReason = "business_exception"
	ReviewConfirmedThreat     ReviewReason = "confirmed_threat"
	ReviewInsufficientContext ReviewReason = "insufficient_context"
)

type ReviewFindingRequest struct {
	ContractVersion      string        `json:"contract_version"`
	IdempotencyKey       string        `json:"idempotency_key"`
	TenantID             string        `json:"tenant_id"`
	FindingID            string        `json:"finding_id"`
	SessionID            string        `json:"session_id"`
	ConversationRevision string        `json:"conversation_revision"`
	MessageID            string        `json:"message_id"`
	MessageDigest        string        `json:"message_digest"`
	AttachmentDigest     string        `json:"attachment_digest"`
	ContextDigest        string        `json:"context_digest"`
	Outcome              ReviewOutcome `json:"outcome"`
	Reason               ReviewReason  `json:"reason"`
	ActorID              string        `json:"actor_id"`
}

func (request ReviewFindingRequest) Normalize() ReviewFindingRequest {
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.FindingID = strings.TrimSpace(request.FindingID)
	request.SessionID = strings.TrimSpace(request.SessionID)
	request.ConversationRevision = strings.TrimSpace(request.ConversationRevision)
	request.MessageID = strings.TrimSpace(request.MessageID)
	request.MessageDigest = strings.ToLower(strings.TrimSpace(request.MessageDigest))
	request.AttachmentDigest = strings.ToLower(strings.TrimSpace(request.AttachmentDigest))
	request.ContextDigest = strings.ToLower(strings.TrimSpace(request.ContextDigest))
	request.ActorID = strings.TrimSpace(request.ActorID)
	return request
}

func (request ReviewFindingRequest) Validate() error {
	if request.ContractVersion != ReviewContractVersion {
		return fmt.Errorf("contract_version must be %q", ReviewContractVersion)
	}
	for name, value := range map[string]string{
		"idempotency_key": request.IdempotencyKey, "tenant_id": request.TenantID,
		"finding_id": request.FindingID, "session_id": request.SessionID,
		"conversation_revision": request.ConversationRevision, "message_id": request.MessageID,
		"actor_id": request.ActorID,
	} {
		if err := validateIdentity(name, value); err != nil {
			return err
		}
	}
	for name, value := range map[string]string{
		"message_digest": request.MessageDigest, "attachment_digest": request.AttachmentDigest,
		"context_digest": request.ContextDigest,
	} {
		if !validDigest(value) {
			return fmt.Errorf("%s is invalid", name)
		}
	}
	switch request.Outcome {
	case ReviewApprove:
		if request.Reason != ReviewFalsePositive && request.Reason != ReviewBusinessException {
			return errors.New("approved review reason is invalid")
		}
	case ReviewReject:
		if request.Reason != ReviewConfirmedThreat && request.Reason != ReviewInsufficientContext {
			return errors.New("rejected review reason is invalid")
		}
	default:
		return errors.New("review outcome is invalid")
	}
	return nil
}

func (request ReviewFindingRequest) Fingerprint() (string, error) {
	request = request.Normalize()
	if err := request.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	return digest(string(encoded)), nil
}

type HumanReview struct {
	ContractVersion string        `json:"contract_version"`
	ReviewID        string        `json:"review_id"`
	FindingID       string        `json:"finding_id"`
	DecisionID      string        `json:"decision_id"`
	Outcome         ReviewOutcome `json:"outcome"`
	Reason          ReviewReason  `json:"reason"`
	ActorID         string        `json:"actor_id"`
	ReviewedAt      int64         `json:"reviewed_at"`
}

type FeedbackKind string

const (
	FeedbackFalsePositive   FeedbackKind = "false_positive"
	FeedbackFalseNegative   FeedbackKind = "false_negative"
	FeedbackConfirmedThreat FeedbackKind = "confirmed_threat"
)

func (kind FeedbackKind) Valid() bool {
	return kind == FeedbackFalsePositive || kind == FeedbackFalseNegative || kind == FeedbackConfirmedThreat
}

type CreateSecurityFeedbackRequest struct {
	ContractVersion string       `json:"contract_version"`
	IdempotencyKey  string       `json:"idempotency_key"`
	TenantID        string       `json:"tenant_id"`
	DecisionID      string       `json:"decision_id"`
	SessionID       string       `json:"session_id"`
	MessageID       string       `json:"message_id"`
	MessageDigest   string       `json:"message_digest"`
	Kind            FeedbackKind `json:"kind"`
	ActorID         string       `json:"actor_id"`
}

func (request CreateSecurityFeedbackRequest) Normalize() CreateSecurityFeedbackRequest {
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.DecisionID = strings.TrimSpace(request.DecisionID)
	request.SessionID = strings.TrimSpace(request.SessionID)
	request.MessageID = strings.TrimSpace(request.MessageID)
	request.MessageDigest = strings.ToLower(strings.TrimSpace(request.MessageDigest))
	request.ActorID = strings.TrimSpace(request.ActorID)
	return request
}

func (request CreateSecurityFeedbackRequest) Validate() error {
	if request.ContractVersion != ReviewContractVersion {
		return fmt.Errorf("contract_version must be %q", ReviewContractVersion)
	}
	for name, value := range map[string]string{
		"idempotency_key": request.IdempotencyKey, "tenant_id": request.TenantID,
		"decision_id": request.DecisionID, "session_id": request.SessionID,
		"message_id": request.MessageID, "actor_id": request.ActorID,
	} {
		if err := validateIdentity(name, value); err != nil {
			return err
		}
	}
	if !validDigest(request.MessageDigest) {
		return errors.New("message_digest is invalid")
	}
	if !request.Kind.Valid() {
		return errors.New("feedback kind is invalid")
	}
	return nil
}

func (request CreateSecurityFeedbackRequest) Fingerprint() (string, error) {
	request = request.Normalize()
	if err := request.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	return digest(string(encoded)), nil
}

type SecurityFeedback struct {
	ContractVersion string       `json:"contract_version"`
	FeedbackID      string       `json:"feedback_id"`
	DecisionID      string       `json:"decision_id"`
	Kind            FeedbackKind `json:"kind"`
	ActorID         string       `json:"actor_id"`
	CreatedAt       int64        `json:"created_at"`
}
