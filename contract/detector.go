package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	DetectorContractVersion = "conversation-message-detector-release-v1"
	MaxDetectorRules        = 256
	MaxConditionNodes       = 64
	MaxConditionDepth       = 8
	MaxRegexPatternBytes    = 1024
)

type DetectorRuleMode string

const (
	DetectorRuleEnforce  DetectorRuleMode = "enforce"
	DetectorRuleShadow   DetectorRuleMode = "shadow"
	DetectorRuleDisabled DetectorRuleMode = "disabled"
)

func (mode DetectorRuleMode) Valid() bool {
	return mode == DetectorRuleEnforce || mode == DetectorRuleShadow || mode == DetectorRuleDisabled
}

type RiskAggregation string

const (
	RiskAggregationMax RiskAggregation = "max"
	RiskAggregationSum RiskAggregation = "sum"
)

func (aggregation RiskAggregation) Valid() bool {
	return aggregation == RiskAggregationMax || aggregation == RiskAggregationSum
}

type RiskThresholds struct {
	Medium   int `json:"medium"`
	High     int `json:"high"`
	Critical int `json:"critical"`
}

func DefaultRiskThresholds() RiskThresholds {
	return RiskThresholds{Medium: 40, High: 70, Critical: 100}
}

func (thresholds RiskThresholds) Validate() error {
	if thresholds.Medium < 1 || thresholds.Medium >= thresholds.High || thresholds.High >= thresholds.Critical {
		return errors.New("risk thresholds must satisfy 1 <= medium < high < critical")
	}
	if thresholds.Critical > 10000 {
		return errors.New("critical risk threshold must not exceed 10000")
	}
	return nil
}

type DetectorCondition struct {
	Field      string              `json:"field,omitempty"`
	Operator   string              `json:"operator,omitempty"`
	Value      json.RawMessage     `json:"value,omitempty"`
	Logic      string              `json:"logic,omitempty"`
	Conditions []DetectorCondition `json:"conditions,omitempty"`
}

func (condition DetectorCondition) Validate() error {
	nodes := 0
	return condition.validate(1, &nodes)
}

func (condition DetectorCondition) validate(depth int, nodes *int) error {
	(*nodes)++
	if depth > MaxConditionDepth || *nodes > MaxConditionNodes {
		return errors.New("condition tree exceeds its complexity limit")
	}
	logic := strings.ToLower(strings.TrimSpace(condition.Logic))
	if logic != "" {
		if condition.Field != "" || condition.Operator != "" || len(condition.Value) != 0 {
			return errors.New("condition group cannot also contain a leaf expression")
		}
		if logic != "and" && logic != "or" && logic != "not" {
			return fmt.Errorf("condition logic %q is invalid", condition.Logic)
		}
		if len(condition.Conditions) == 0 || (logic == "not" && len(condition.Conditions) != 1) {
			return fmt.Errorf("condition logic %q has an invalid child count", condition.Logic)
		}
		for _, child := range condition.Conditions {
			if err := child.validate(depth+1, nodes); err != nil {
				return err
			}
		}
		return nil
	}
	if len(condition.Conditions) != 0 {
		return errors.New("leaf condition cannot contain child conditions")
	}
	if !validDetectorField(condition.Field) {
		return fmt.Errorf("detector field %q is invalid", condition.Field)
	}
	operator := strings.ToLower(strings.TrimSpace(condition.Operator))
	if !validDetectorOperator(operator) {
		return fmt.Errorf("detector operator %q is invalid", condition.Operator)
	}
	if operator != "exists" && operator != "is_empty" && len(condition.Value) == 0 {
		return errors.New("leaf condition value is required")
	}
	if len(condition.Value) != 0 && !json.Valid(condition.Value) {
		return errors.New("leaf condition value is not valid JSON")
	}
	if len(condition.Value) != 0 {
		var value any
		if err := json.Unmarshal(condition.Value, &value); err != nil || !validConditionValue(value) {
			return errors.New("leaf condition value must be a scalar or an array of scalars")
		}
	}
	if operator == "regex" || operator == "matches" {
		var pattern string
		if err := json.Unmarshal(condition.Value, &pattern); err != nil {
			return errors.New("regex condition value must be a string")
		}
		if len(pattern) == 0 || len(pattern) > MaxRegexPatternBytes {
			return fmt.Errorf("regex pattern must contain 1 to %d bytes", MaxRegexPatternBytes)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("regex pattern is invalid: %w", err)
		}
	}
	return nil
}

func validConditionValue(value any) bool {
	switch typed := value.(type) {
	case nil, string, bool, float64:
		return true
	case []any:
		for _, item := range typed {
			switch item.(type) {
			case nil, string, bool, float64:
			default:
				return false
			}
		}
		return true
	default:
		return false
	}
}

func validDetectorField(field string) bool {
	switch strings.TrimSpace(field) {
	case "conversation.expanded", "conversation.raw", "message.expanded", "message.raw",
		"tenant_id", "organization_id", "user_id", "role_key", "device_id", "source",
		"session_id", "conversation_revision", "message_id", "recent_message_count",
		"attachment_count", "capability_count", "automated_source":
		return true
	default:
		return false
	}
}

func validDetectorOperator(operator string) bool {
	switch operator {
	case "eq", "==", "ne", "!=", "gt", ">", "gte", ">=", "lt", "<", "lte", "<=",
		"in", "not_in", "contains", "not_contains", "regex", "matches", "prefix",
		"starts_with", "suffix", "ends_with", "exists", "is_empty":
		return true
	default:
		return false
	}
}

type DetectorRuleDefinition struct {
	RuleID           string            `json:"rule_id"`
	Name             string            `json:"name"`
	Category         string            `json:"category"`
	Mode             DetectorRuleMode  `json:"mode"`
	Priority         int               `json:"priority"`
	RiskScore        int               `json:"risk_score"`
	SamplePercentage int               `json:"sample_percentage"`
	StartsAt         int64             `json:"starts_at,omitempty"`
	EndsAt           int64             `json:"ends_at,omitempty"`
	Condition        DetectorCondition `json:"condition"`
}

func (rule DetectorRuleDefinition) Validate() error {
	for name, value := range map[string]string{"rule_id": rule.RuleID, "name": rule.Name, "category": rule.Category} {
		if err := validateIdentity(name, strings.TrimSpace(value)); err != nil {
			return err
		}
	}
	if !rule.Mode.Valid() {
		return errors.New("detector rule mode is invalid")
	}
	if rule.Priority < -100000 || rule.Priority > 100000 {
		return errors.New("detector rule priority is invalid")
	}
	if rule.RiskScore < 1 || rule.RiskScore > 10000 {
		return errors.New("detector rule risk_score must be between 1 and 10000")
	}
	if rule.SamplePercentage < 1 || rule.SamplePercentage > 100 {
		return errors.New("detector rule sample_percentage must be between 1 and 100")
	}
	if rule.StartsAt < 0 || rule.EndsAt < 0 || (rule.EndsAt > 0 && rule.EndsAt <= rule.StartsAt) {
		return errors.New("detector rule time window is invalid")
	}
	return rule.Condition.Validate()
}

type CreateDetectorReleaseRequest struct {
	DetectorID     string                   `json:"detector_id"`
	TenantID       string                   `json:"tenant_id"`
	OrganizationID string                   `json:"organization_id,omitempty"`
	RoleKey        string                   `json:"role_key,omitempty"`
	Source         MessageSource            `json:"source,omitempty"`
	Priority       int                      `json:"priority"`
	Aggregation    RiskAggregation          `json:"aggregation"`
	Thresholds     RiskThresholds           `json:"thresholds"`
	Rules          []DetectorRuleDefinition `json:"rules"`
	ActorID        string                   `json:"actor_id"`
}

func (request CreateDetectorReleaseRequest) Normalize() CreateDetectorReleaseRequest {
	request.DetectorID = strings.TrimSpace(request.DetectorID)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.OrganizationID = strings.TrimSpace(request.OrganizationID)
	request.RoleKey = strings.TrimSpace(request.RoleKey)
	request.ActorID = strings.TrimSpace(request.ActorID)
	request.Rules = append([]DetectorRuleDefinition(nil), request.Rules...)
	for index := range request.Rules {
		request.Rules[index].RuleID = strings.TrimSpace(request.Rules[index].RuleID)
		request.Rules[index].Name = strings.TrimSpace(request.Rules[index].Name)
		request.Rules[index].Category = strings.TrimSpace(request.Rules[index].Category)
		request.Rules[index].Condition = normalizeDetectorCondition(request.Rules[index].Condition)
	}
	return request
}

func normalizeDetectorCondition(condition DetectorCondition) DetectorCondition {
	condition.Field = strings.TrimSpace(condition.Field)
	condition.Operator = strings.ToLower(strings.TrimSpace(condition.Operator))
	condition.Logic = strings.ToLower(strings.TrimSpace(condition.Logic))
	condition.Conditions = append([]DetectorCondition(nil), condition.Conditions...)
	for index := range condition.Conditions {
		condition.Conditions[index] = normalizeDetectorCondition(condition.Conditions[index])
	}
	return condition
}

func (request CreateDetectorReleaseRequest) Validate() error {
	for name, value := range map[string]string{
		"detector_id": request.DetectorID, "tenant_id": request.TenantID, "actor_id": request.ActorID,
	} {
		if err := validateIdentity(name, value); err != nil {
			return err
		}
	}
	for name, value := range map[string]string{"organization_id": request.OrganizationID, "role_key": request.RoleKey} {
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
	if !request.Aggregation.Valid() {
		return errors.New("risk aggregation is invalid")
	}
	if err := request.Thresholds.Validate(); err != nil {
		return err
	}
	if len(request.Rules) == 0 || len(request.Rules) > MaxDetectorRules {
		return fmt.Errorf("rules must contain 1 to %d items", MaxDetectorRules)
	}
	seen := make(map[string]struct{}, len(request.Rules))
	for index, rule := range request.Rules {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("rules[%d]: %w", index, err)
		}
		if _, found := seen[rule.RuleID]; found {
			return fmt.Errorf("rules[%d].rule_id is duplicated", index)
		}
		seen[rule.RuleID] = struct{}{}
	}
	return nil
}

type DetectorReleaseDefinition struct {
	ContractVersion string                   `json:"contract_version"`
	ReleaseID       string                   `json:"release_id"`
	DetectorID      string                   `json:"detector_id"`
	TenantID        string                   `json:"tenant_id"`
	OrganizationID  string                   `json:"organization_id,omitempty"`
	RoleKey         string                   `json:"role_key,omitempty"`
	Source          MessageSource            `json:"source,omitempty"`
	Priority        int                      `json:"priority"`
	Aggregation     RiskAggregation          `json:"aggregation"`
	Thresholds      RiskThresholds           `json:"thresholds"`
	Rules           []DetectorRuleDefinition `json:"rules"`
	CreatedAt       int64                    `json:"created_at"`
}

type DetectorRelease struct {
	Definition        DetectorReleaseDefinition `json:"definition"`
	KeyID             string                    `json:"key_id"`
	Signature         string                    `json:"signature"`
	Active            bool                      `json:"active"`
	RolloutPercentage int                       `json:"rollout_percentage"`
	ActivatedAt       int64                     `json:"activated_at,omitempty"`
}

type DetectorReleaseList struct {
	Items []DetectorRelease `json:"items"`
}
