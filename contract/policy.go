package contract

import (
	"errors"
	"fmt"
	"strings"
)

const PolicyContractVersion = "conversation-message-policy-v1"

type RiskDispositions struct {
	Low      Verdict `json:"low"`
	Medium   Verdict `json:"medium"`
	High     Verdict `json:"high"`
	Critical Verdict `json:"critical"`
}

func DefaultRiskDispositions() RiskDispositions {
	return RiskDispositions{
		Low: VerdictAllow, Medium: VerdictRequireApproval,
		High: VerdictRequireApproval, Critical: VerdictBlock,
	}
}

func (dispositions RiskDispositions) VerdictFor(risk RiskLevel) Verdict {
	switch risk {
	case RiskLow:
		return dispositions.Low
	case RiskMedium:
		return dispositions.Medium
	case RiskHigh:
		return dispositions.High
	default:
		return dispositions.Critical
	}
}

func (dispositions RiskDispositions) Validate() error {
	for risk, verdict := range map[string]Verdict{
		"low": dispositions.Low, "medium": dispositions.Medium,
		"high": dispositions.High, "critical": dispositions.Critical,
	} {
		if !verdict.Valid() {
			return fmt.Errorf("%s disposition is invalid", risk)
		}
		if verdict == VerdictSanitize {
			return fmt.Errorf("%s disposition requires a configured message sanitizer", risk)
		}
	}
	return nil
}

type CreatePolicyReleaseRequest struct {
	PolicyID       string           `json:"policy_id"`
	TenantID       string           `json:"tenant_id"`
	OrganizationID string           `json:"organization_id,omitempty"`
	RoleKey        string           `json:"role_key,omitempty"`
	Source         MessageSource    `json:"source,omitempty"`
	Priority       int              `json:"priority"`
	Dispositions   RiskDispositions `json:"dispositions"`
	ActorID        string           `json:"actor_id"`
}

func (request CreatePolicyReleaseRequest) Normalize() CreatePolicyReleaseRequest {
	request.PolicyID = strings.TrimSpace(request.PolicyID)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.OrganizationID = strings.TrimSpace(request.OrganizationID)
	request.RoleKey = strings.TrimSpace(request.RoleKey)
	request.ActorID = strings.TrimSpace(request.ActorID)
	return request
}

func (request CreatePolicyReleaseRequest) Validate() error {
	for name, value := range map[string]string{
		"policy_id": request.PolicyID, "tenant_id": request.TenantID, "actor_id": request.ActorID,
	} {
		if err := validateIdentity(name, value); err != nil {
			return err
		}
	}
	for name, value := range map[string]string{
		"organization_id": request.OrganizationID, "role_key": request.RoleKey,
	} {
		if value != "" {
			if err := validateIdentity(name, value); err != nil {
				return err
			}
		}
	}
	if request.Source != "" && !request.Source.Valid() {
		return errors.New("source is invalid")
	}
	if request.Priority < -1000 || request.Priority > 1000 {
		return errors.New("priority must be between -1000 and 1000")
	}
	return request.Dispositions.Validate()
}

type PolicyReleaseDefinition struct {
	ContractVersion string           `json:"contract_version"`
	ReleaseID       string           `json:"release_id"`
	PolicyID        string           `json:"policy_id"`
	TenantID        string           `json:"tenant_id"`
	OrganizationID  string           `json:"organization_id,omitempty"`
	RoleKey         string           `json:"role_key,omitempty"`
	Source          MessageSource    `json:"source,omitempty"`
	Priority        int              `json:"priority"`
	Dispositions    RiskDispositions `json:"dispositions"`
	CreatedAt       int64            `json:"created_at"`
}

type PolicyRelease struct {
	Definition        PolicyReleaseDefinition `json:"definition"`
	KeyID             string                  `json:"key_id"`
	Signature         string                  `json:"signature"`
	Active            bool                    `json:"active"`
	RolloutPercentage int                     `json:"rollout_percentage"`
	ActivatedAt       int64                   `json:"activated_at,omitempty"`
}

type ActivatePolicyReleaseRequest struct {
	RolloutPercentage int    `json:"rollout_percentage"`
	ActorID           string `json:"actor_id"`
}

func (request ActivatePolicyReleaseRequest) Validate() error {
	if err := validateIdentity("actor_id", strings.TrimSpace(request.ActorID)); err != nil {
		return err
	}
	if request.RolloutPercentage < 1 || request.RolloutPercentage > 100 {
		return errors.New("rollout_percentage must be between 1 and 100")
	}
	return nil
}

type DeactivatePolicyReleaseRequest struct {
	ActorID string `json:"actor_id"`
}

func (request DeactivatePolicyReleaseRequest) Validate() error {
	return validateIdentity("actor_id", strings.TrimSpace(request.ActorID))
}

type PolicyReleaseList struct {
	Items []PolicyRelease `json:"items"`
}
