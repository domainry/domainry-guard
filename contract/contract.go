package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const Version = "conversation-message-admission-v1"

const (
	MaxMessageBytes       = 1 << 20
	MaxAttachmentCount    = 16
	MaxAttachmentTextSize = 256 << 10
	MaxRecentMessages     = 10
	MaxCapabilities       = 128
)

type MessageSource string

const (
	SourceDesktop     MessageSource = "desktop"
	SourceWeb         MessageSource = "web"
	SourceMobile      MessageSource = "mobile"
	SourceAgent       MessageSource = "agent"
	SourceAutomation  MessageSource = "automation"
	SourceIntegration MessageSource = "integration"
	SourceAPI         MessageSource = "api"
)

func (source MessageSource) Valid() bool {
	switch source {
	case SourceDesktop, SourceWeb, SourceMobile, SourceAgent, SourceAutomation, SourceIntegration, SourceAPI:
		return true
	default:
		return false
	}
}

type Verdict string

const (
	VerdictAllow           Verdict = "allow"
	VerdictBlock           Verdict = "block"
	VerdictRequireApproval Verdict = "require_approval"
	VerdictSanitize        Verdict = "sanitize"
	VerdictQuarantine      Verdict = "quarantine"
)

func (verdict Verdict) Admitted() bool {
	return verdict == VerdictAllow || verdict == VerdictSanitize
}

func (verdict Verdict) Valid() bool {
	switch verdict {
	case VerdictAllow, VerdictBlock, VerdictRequireApproval, VerdictSanitize, VerdictQuarantine:
		return true
	default:
		return false
	}
}

type DispositionAction string

const (
	ActionAdmit           DispositionAction = "admit"
	ActionAdmitSanitized  DispositionAction = "admit_sanitized"
	ActionReject          DispositionAction = "reject"
	ActionRequestApproval DispositionAction = "request_approval"
	ActionQuarantine      DispositionAction = "quarantine"
)

func (verdict Verdict) AllowedActions() []DispositionAction {
	switch verdict {
	case VerdictAllow:
		return []DispositionAction{ActionAdmit}
	case VerdictSanitize:
		return []DispositionAction{ActionAdmitSanitized}
	case VerdictRequireApproval:
		return []DispositionAction{ActionRequestApproval, ActionReject}
	case VerdictQuarantine:
		return []DispositionAction{ActionQuarantine, ActionReject}
	default:
		return []DispositionAction{ActionReject}
	}
}

type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

type Attachment struct {
	ID        string `json:"id"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256,omitempty"`
	Text      string `json:"text,omitempty"`
}

type RecentMessage struct {
	MessageID string `json:"message_id"`
	Content   string `json:"content"`
}

type EvaluateConversationMessageRequest struct {
	ContractVersion      string          `json:"contract_version"`
	IdempotencyKey       string          `json:"idempotency_key"`
	TenantID             string          `json:"tenant_id"`
	OrganizationID       string          `json:"organization_id,omitempty"`
	UserID               string          `json:"user_id"`
	RoleKey              string          `json:"role_key"`
	DeviceID             string          `json:"device_id,omitempty"`
	Source               MessageSource   `json:"source"`
	SessionID            string          `json:"session_id"`
	ConversationRevision string          `json:"conversation_revision"`
	MessageID            string          `json:"message_id"`
	Content              string          `json:"content"`
	Attachments          []Attachment    `json:"attachments,omitempty"`
	Capabilities         []string        `json:"capabilities,omitempty"`
	RecentMessages       []RecentMessage `json:"recent_messages,omitempty"`
}

func (request EvaluateConversationMessageRequest) Normalize() EvaluateConversationMessageRequest {
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.OrganizationID = strings.TrimSpace(request.OrganizationID)
	request.UserID = strings.TrimSpace(request.UserID)
	request.RoleKey = strings.TrimSpace(request.RoleKey)
	request.DeviceID = strings.TrimSpace(request.DeviceID)
	request.SessionID = strings.TrimSpace(request.SessionID)
	request.ConversationRevision = strings.TrimSpace(request.ConversationRevision)
	request.MessageID = strings.TrimSpace(request.MessageID)
	request.Capabilities = append([]string(nil), request.Capabilities...)
	for index := range request.Capabilities {
		request.Capabilities[index] = strings.TrimSpace(request.Capabilities[index])
	}
	sort.Strings(request.Capabilities)
	request.Capabilities = compactStrings(request.Capabilities)
	request.Attachments = append([]Attachment(nil), request.Attachments...)
	for index := range request.Attachments {
		attachment := &request.Attachments[index]
		attachment.ID = strings.TrimSpace(attachment.ID)
		attachment.MediaType = strings.TrimSpace(attachment.MediaType)
		attachment.SHA256 = strings.ToLower(strings.TrimSpace(attachment.SHA256))
		if attachment.SHA256 == "" && attachment.Text != "" {
			attachment.SHA256 = digest(attachment.Text)
		}
	}
	request.RecentMessages = append([]RecentMessage(nil), request.RecentMessages...)
	for index := range request.RecentMessages {
		request.RecentMessages[index].MessageID = strings.TrimSpace(request.RecentMessages[index].MessageID)
	}
	return request
}

func (request EvaluateConversationMessageRequest) Validate() error {
	if request.ContractVersion != Version {
		return fmt.Errorf("contract_version must be %q", Version)
	}
	for name, value := range map[string]string{
		"idempotency_key":       request.IdempotencyKey,
		"tenant_id":             request.TenantID,
		"user_id":               request.UserID,
		"role_key":              request.RoleKey,
		"session_id":            request.SessionID,
		"conversation_revision": request.ConversationRevision,
		"message_id":            request.MessageID,
	} {
		if err := validateIdentity(name, value); err != nil {
			return err
		}
	}
	if !request.Source.Valid() {
		return errors.New("source is invalid")
	}
	if request.OrganizationID != "" {
		if err := validateIdentity("organization_id", request.OrganizationID); err != nil {
			return err
		}
	}
	if strings.TrimSpace(request.Content) == "" {
		return errors.New("content must not be empty")
	}
	if len([]byte(request.Content)) > MaxMessageBytes {
		return fmt.Errorf("content exceeds %d bytes", MaxMessageBytes)
	}
	if len(request.Attachments) > MaxAttachmentCount {
		return fmt.Errorf("attachments exceeds %d items", MaxAttachmentCount)
	}
	for index, attachment := range request.Attachments {
		if err := validateIdentity(fmt.Sprintf("attachments[%d].id", index), attachment.ID); err != nil {
			return err
		}
		if attachment.MediaType == "" || len(attachment.MediaType) > 160 {
			return fmt.Errorf("attachments[%d].media_type is invalid", index)
		}
		if len([]byte(attachment.Text)) > MaxAttachmentTextSize {
			return fmt.Errorf("attachments[%d].text exceeds %d bytes", index, MaxAttachmentTextSize)
		}
		if !validDigest(attachment.SHA256) {
			return fmt.Errorf("attachments[%d].sha256 is invalid", index)
		}
		if attachment.Text != "" && digest(attachment.Text) != attachment.SHA256 {
			return fmt.Errorf("attachments[%d].sha256 does not match text", index)
		}
	}
	if len(request.Capabilities) > MaxCapabilities {
		return fmt.Errorf("capabilities exceeds %d items", MaxCapabilities)
	}
	for index, capability := range request.Capabilities {
		if capability == "" || len(capability) > 200 {
			return fmt.Errorf("capabilities[%d] is invalid", index)
		}
	}
	if len(request.RecentMessages) > MaxRecentMessages {
		return fmt.Errorf("recent_messages exceeds %d items", MaxRecentMessages)
	}
	for index, message := range request.RecentMessages {
		if err := validateIdentity(fmt.Sprintf("recent_messages[%d].message_id", index), message.MessageID); err != nil {
			return err
		}
		if len([]byte(message.Content)) > MaxMessageBytes {
			return fmt.Errorf("recent_messages[%d].content exceeds %d bytes", index, MaxMessageBytes)
		}
	}
	return nil
}

func (request EvaluateConversationMessageRequest) Fingerprint() (string, error) {
	normalized := request.Normalize()
	if err := normalized.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func (request EvaluateConversationMessageRequest) MessageFactsFingerprint() (string, error) {
	request.IdempotencyKey = "message_facts"
	return request.Fingerprint()
}

func (request EvaluateConversationMessageRequest) ContentDigest() string {
	return digest(request.Content)
}

func (request EvaluateConversationMessageRequest) AttachmentDigest() string {
	type attachmentIdentity struct {
		ID        string `json:"id"`
		MediaType string `json:"media_type"`
		SHA256    string `json:"sha256"`
	}
	identities := make([]attachmentIdentity, 0, len(request.Attachments))
	for _, attachment := range request.Normalize().Attachments {
		identities = append(identities, attachmentIdentity{
			ID: attachment.ID, MediaType: attachment.MediaType, SHA256: attachment.SHA256,
		})
	}
	encoded, _ := json.Marshal(identities)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func (request EvaluateConversationMessageRequest) ContextDigest() string {
	type contextIdentity struct {
		MessageID string `json:"message_id"`
		Digest    string `json:"digest"`
	}
	identities := make([]contextIdentity, 0, len(request.RecentMessages))
	for _, message := range request.RecentMessages {
		identities = append(identities, contextIdentity{MessageID: message.MessageID, Digest: digest(message.Content)})
	}
	encoded, _ := json.Marshal(identities)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

type EvaluateConversationMessageResponse struct {
	ContractVersion  string              `json:"contract_version"`
	DecisionID       string              `json:"decision_id"`
	FindingID        string              `json:"finding_id,omitempty"`
	Verdict          Verdict             `json:"verdict"`
	RiskLevel        RiskLevel           `json:"risk_level"`
	ReasonCodes      []string            `json:"reason_codes,omitempty"`
	AllowedActions   []DispositionAction `json:"allowed_actions"`
	MessageDigest    string              `json:"message_digest"`
	AttachmentDigest string              `json:"attachment_digest"`
	ContextDigest    string              `json:"context_digest"`
	PolicyRevision   string              `json:"policy_revision"`
	DetectorRelease  string              `json:"detector_release"`
	AdmissionToken   string              `json:"admission_token,omitempty"`
	DecidedAt        int64               `json:"decided_at"`
	ExpiresAt        int64               `json:"expires_at,omitempty"`
}

type AdmissionClaims struct {
	ContractVersion      string        `json:"contract_version"`
	DecisionID           string        `json:"decision_id"`
	AdmissionKind        AdmissionKind `json:"admission_kind"`
	ReviewID             string        `json:"review_id,omitempty"`
	TenantID             string        `json:"tenant_id"`
	OrganizationID       string        `json:"organization_id,omitempty"`
	UserID               string        `json:"user_id"`
	RoleKey              string        `json:"role_key"`
	DeviceID             string        `json:"device_id,omitempty"`
	Source               MessageSource `json:"source"`
	SessionID            string        `json:"session_id"`
	ConversationRevision string        `json:"conversation_revision"`
	MessageID            string        `json:"message_id"`
	MessageDigest        string        `json:"message_digest"`
	AttachmentDigest     string        `json:"attachment_digest"`
	ContextDigest        string        `json:"context_digest"`
	Verdict              Verdict       `json:"verdict"`
	PolicyRevision       string        `json:"policy_revision"`
	DetectorRelease      string        `json:"detector_release"`
	Nonce                string        `json:"nonce"`
	IssuedAt             int64         `json:"issued_at"`
	ExpiresAt            int64         `json:"expires_at"`
}

type CurrentKeyResponse struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

type ConsumeAdmissionRequest struct {
	AdmissionToken string `json:"admission_token"`
	ConsumptionID  string `json:"consumption_id"`
}

type AdmissionConsumption struct {
	DecisionID    string `json:"decision_id"`
	Nonce         string `json:"nonce"`
	ConsumptionID string `json:"consumption_id"`
	ConsumedAt    int64  `json:"consumed_at"`
}

type ConversationMessageDecision struct {
	ContractVersion      string              `json:"contract_version"`
	DecisionID           string              `json:"decision_id"`
	FindingID            string              `json:"finding_id,omitempty"`
	TenantID             string              `json:"tenant_id"`
	OrganizationID       string              `json:"organization_id,omitempty"`
	UserID               string              `json:"user_id"`
	RoleKey              string              `json:"role_key"`
	DeviceID             string              `json:"device_id,omitempty"`
	Source               MessageSource       `json:"source"`
	SessionID            string              `json:"session_id"`
	ConversationRevision string              `json:"conversation_revision"`
	MessageID            string              `json:"message_id"`
	Verdict              Verdict             `json:"verdict"`
	RiskLevel            RiskLevel           `json:"risk_level"`
	ReasonCodes          []string            `json:"reason_codes,omitempty"`
	AllowedActions       []DispositionAction `json:"allowed_actions"`
	MessageDigest        string              `json:"message_digest"`
	AttachmentDigest     string              `json:"attachment_digest"`
	ContextDigest        string              `json:"context_digest"`
	PolicyRevision       string              `json:"policy_revision"`
	DetectorRelease      string              `json:"detector_release"`
	AdmissionTokenDigest string              `json:"admission_token_digest,omitempty"`
	DecidedAt            int64               `json:"decided_at"`
	ExpiresAt            int64               `json:"expires_at,omitempty"`
}

type SecurityFinding struct {
	FindingID            string              `json:"finding_id"`
	DecisionID           string              `json:"decision_id"`
	TenantID             string              `json:"tenant_id"`
	OrganizationID       string              `json:"organization_id,omitempty"`
	UserID               string              `json:"user_id"`
	RoleKey              string              `json:"role_key"`
	DeviceID             string              `json:"device_id,omitempty"`
	Source               MessageSource       `json:"source"`
	SessionID            string              `json:"session_id"`
	ConversationRevision string              `json:"conversation_revision"`
	MessageID            string              `json:"message_id"`
	Verdict              Verdict             `json:"verdict"`
	RiskLevel            RiskLevel           `json:"risk_level"`
	ReasonCodes          []string            `json:"reason_codes,omitempty"`
	AllowedActions       []DispositionAction `json:"allowed_actions"`
	MessageDigest        string              `json:"message_digest"`
	AttachmentDigest     string              `json:"attachment_digest"`
	ContextDigest        string              `json:"context_digest"`
	PolicyRevision       string              `json:"policy_revision"`
	DetectorRelease      string              `json:"detector_release"`
	CreatedAt            int64               `json:"created_at"`
}

type SecurityFindingReviewStatus string

const (
	SecurityFindingPending  SecurityFindingReviewStatus = "pending"
	SecurityFindingReviewed SecurityFindingReviewStatus = "reviewed"
)

type SecurityFindingListItem struct {
	Finding       SecurityFinding             `json:"finding"`
	ReviewStatus  SecurityFindingReviewStatus `json:"review_status"`
	ReviewID      string                      `json:"review_id,omitempty"`
	ReviewOutcome ReviewOutcome               `json:"review_outcome,omitempty"`
	ReviewReason  ReviewReason                `json:"review_reason,omitempty"`
	ReviewedAt    int64                       `json:"reviewed_at,omitempty"`
}

type SecurityFindingList struct {
	Total int                       `json:"total"`
	Items []SecurityFindingListItem `json:"items"`
}

type ErrorResponse struct {
	Code      string            `json:"code"`
	Message   string            `json:"message"`
	RequestID string            `json:"request_id,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
}

func validateIdentity(name, value string) error {
	if value == "" || len(value) > 200 || strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%s is invalid", name)
	}
	return nil
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func compactStrings(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value == "" || len(result) > 0 && result[len(result)-1] == value {
			continue
		}
		result = append(result, value)
	}
	return result
}
