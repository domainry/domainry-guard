package contract

const RiskSignalContractVersion = "conversation-message-risk-signal-v1"

type RiskSignalRequest struct {
	ContractVersion  string          `json:"contract_version"`
	ReleaseID        string          `json:"release_id"`
	Source           MessageSource   `json:"source"`
	Content          string          `json:"content"`
	Attachments      []Attachment    `json:"attachments,omitempty"`
	Capabilities     []string        `json:"capabilities,omitempty"`
	RecentMessages   []RecentMessage `json:"recent_messages,omitempty"`
	MessageDigest    string          `json:"message_digest"`
	AttachmentDigest string          `json:"attachment_digest"`
	ContextDigest    string          `json:"context_digest"`
}

type RiskSignalResponse struct {
	ContractVersion string   `json:"contract_version"`
	ReleaseID       string   `json:"release_id"`
	RiskScore       int      `json:"risk_score"`
	ReasonCodes     []string `json:"reason_codes,omitempty"`
}
