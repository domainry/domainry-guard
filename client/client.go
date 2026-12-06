package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/domainry/domainry-guard/contract"
)

type Client struct {
	endpoint string
	token    string
	http     *http.Client
}

type AdmittedConversationMessage struct {
	Decision contract.EvaluateConversationMessageResponse
	Claims   contract.AdmissionClaims
}

type ResponseMismatchError struct {
	Field string
}

func (e *ResponseMismatchError) Error() string {
	return "Guard response does not match the evaluated message: " + e.Field
}

type MessageRejectedError struct {
	DecisionID  string
	FindingID   string
	Verdict     contract.Verdict
	RiskLevel   contract.RiskLevel
	ReasonCodes []string
}

func (e *MessageRejectedError) Error() string {
	return fmt.Sprintf("Guard rejected the message with verdict %s (%s)", e.Verdict, e.DecisionID)
}

type ResponseError struct {
	Status  int
	Code    string
	Message string
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("Guard returned HTTP %d: %s: %s", e.Status, e.Code, e.Message)
}

func New(endpoint, token string) (*Client, error) {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	token = strings.TrimSpace(token)
	if endpoint == "" || token == "" {
		return nil, fmt.Errorf("Guard endpoint and token are required")
	}
	return &Client{
		endpoint: endpoint,
		token:    token,
		http:     &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (client *Client) EvaluateConversationMessage(ctx context.Context, input contract.EvaluateConversationMessageRequest) (contract.EvaluateConversationMessageResponse, error) {
	var result contract.EvaluateConversationMessageResponse
	if err := client.request(ctx, http.MethodPost, "/v1/conversation-messages/evaluate", input, &result); err != nil {
		return contract.EvaluateConversationMessageResponse{}, err
	}
	return result, nil
}

func (client *Client) NewAdmissionVerifier(ctx context.Context) (*contract.AdmissionVerifier, error) {
	key, err := client.CurrentKey(ctx)
	if err != nil {
		return nil, err
	}
	return contract.NewAdmissionVerifier(key)
}

func (client *Client) EvaluateAndVerify(ctx context.Context, input contract.EvaluateConversationMessageRequest, verifier *contract.AdmissionVerifier, nowMillis int64) (AdmittedConversationMessage, error) {
	if verifier == nil {
		return AdmittedConversationMessage{}, contract.ErrAdmissionPublicKeyInvalid
	}
	input = input.Normalize()
	if err := input.Validate(); err != nil {
		return AdmittedConversationMessage{}, err
	}
	decision, err := client.EvaluateConversationMessage(ctx, input)
	if err != nil {
		return AdmittedConversationMessage{}, err
	}
	mismatch := func(field string) (AdmittedConversationMessage, error) {
		return AdmittedConversationMessage{}, &ResponseMismatchError{Field: field}
	}
	if decision.ContractVersion != contract.Version {
		return mismatch("contract version")
	}
	if decision.MessageDigest != input.ContentDigest() {
		return mismatch("message digest")
	}
	if decision.AttachmentDigest != input.AttachmentDigest() {
		return mismatch("attachment digest")
	}
	if decision.ContextDigest != input.ContextDigest() {
		return mismatch("context digest")
	}
	expectedActions := decision.Verdict.AllowedActions()
	if !sameActions(decision.AllowedActions, expectedActions) {
		return mismatch("allowed actions")
	}
	if !decision.Verdict.Admitted() {
		return AdmittedConversationMessage{}, &MessageRejectedError{
			DecisionID: decision.DecisionID, FindingID: decision.FindingID,
			Verdict: decision.Verdict, RiskLevel: decision.RiskLevel,
			ReasonCodes: append([]string(nil), decision.ReasonCodes...),
		}
	}
	if decision.AdmissionToken == "" {
		return mismatch("admission token")
	}
	expected := contract.AdmissionExpectation{
		TenantID: input.TenantID, OrganizationID: input.OrganizationID,
		UserID: input.UserID, RoleKey: input.RoleKey, DeviceID: input.DeviceID,
		Source: input.Source, SessionID: input.SessionID,
		ConversationRevision: input.ConversationRevision, MessageID: input.MessageID,
		MessageDigest: decision.MessageDigest, AttachmentDigest: decision.AttachmentDigest,
		ContextDigest: decision.ContextDigest,
	}
	claims, err := verifier.Verify(decision.AdmissionToken, expected, nowMillis)
	var unknown *contract.UnknownAdmissionPublicKeyError
	if errors.As(err, &unknown) {
		key, keyErr := client.AdmissionKey(ctx, unknown.KeyID)
		if keyErr != nil {
			return AdmittedConversationMessage{}, keyErr
		}
		if keyErr = verifier.AddKey(key); keyErr != nil {
			return AdmittedConversationMessage{}, keyErr
		}
		claims, err = verifier.Verify(decision.AdmissionToken, expected, nowMillis)
	}
	if err != nil {
		return AdmittedConversationMessage{}, err
	}
	if claims.DecisionID != decision.DecisionID {
		return mismatch("decision id")
	}
	if claims.Verdict != decision.Verdict {
		return mismatch("verdict")
	}
	if claims.PolicyRevision != decision.PolicyRevision {
		return mismatch("policy revision")
	}
	if claims.DetectorRelease != decision.DetectorRelease {
		return mismatch("detector release")
	}
	if claims.ExpiresAt != decision.ExpiresAt {
		return mismatch("expiration")
	}
	return AdmittedConversationMessage{Decision: decision, Claims: claims}, nil
}

func (client *Client) CurrentKey(ctx context.Context) (contract.CurrentKeyResponse, error) {
	var result contract.CurrentKeyResponse
	if err := client.request(ctx, http.MethodGet, "/v1/admission-keys/current", nil, &result); err != nil {
		return contract.CurrentKeyResponse{}, err
	}
	return result, nil
}

func (client *Client) AdmissionKey(ctx context.Context, keyID string) (contract.CurrentKeyResponse, error) {
	var result contract.CurrentKeyResponse
	path := "/v1/admission-keys/" + url.PathEscape(strings.TrimSpace(keyID))
	if err := client.request(ctx, http.MethodGet, path, nil, &result); err != nil {
		return contract.CurrentKeyResponse{}, err
	}
	return result, nil
}

func (client *Client) ConsumeAdmission(ctx context.Context, admissionToken, consumptionID string) (contract.AdmissionConsumption, error) {
	var result contract.AdmissionConsumption
	input := contract.ConsumeAdmissionRequest{AdmissionToken: admissionToken, ConsumptionID: consumptionID}
	if err := client.request(ctx, http.MethodPost, "/v1/admissions/consume", input, &result); err != nil {
		return contract.AdmissionConsumption{}, err
	}
	return result, nil
}

func (client *Client) ConsumeVerifiedAdmission(ctx context.Context, admitted AdmittedConversationMessage, consumptionID string) (contract.AdmissionConsumption, error) {
	result, err := client.ConsumeAdmission(ctx, admitted.Decision.AdmissionToken, consumptionID)
	if err != nil {
		return contract.AdmissionConsumption{}, err
	}
	if result.DecisionID != admitted.Claims.DecisionID {
		return contract.AdmissionConsumption{}, &ResponseMismatchError{Field: "consumed decision id"}
	}
	if result.Nonce != admitted.Claims.Nonce {
		return contract.AdmissionConsumption{}, &ResponseMismatchError{Field: "consumed nonce"}
	}
	if result.ConsumptionID != strings.TrimSpace(consumptionID) {
		return contract.AdmissionConsumption{}, &ResponseMismatchError{Field: "consumption id"}
	}
	return result, nil
}

func (client *Client) Decision(ctx context.Context, decisionID string) (contract.ConversationMessageDecision, error) {
	var result contract.ConversationMessageDecision
	path := "/v1/conversation-message-decisions/" + url.PathEscape(strings.TrimSpace(decisionID))
	if err := client.request(ctx, http.MethodGet, path, nil, &result); err != nil {
		return contract.ConversationMessageDecision{}, err
	}
	return result, nil
}

func (client *Client) Finding(ctx context.Context, findingID string) (contract.SecurityFinding, error) {
	var result contract.SecurityFinding
	path := "/v1/security-findings/" + url.PathEscape(strings.TrimSpace(findingID))
	if err := client.request(ctx, http.MethodGet, path, nil, &result); err != nil {
		return contract.SecurityFinding{}, err
	}
	return result, nil
}

func (client *Client) ListFindings(ctx context.Context, tenantID string, status contract.SecurityFindingReviewStatus, limit int) (contract.SecurityFindingList, error) {
	var result contract.SecurityFindingList
	query := url.Values{
		"tenant_id": []string{strings.TrimSpace(tenantID)},
		"status":    []string{string(status)},
		"limit":     []string{fmt.Sprintf("%d", limit)},
	}
	if err := client.request(ctx, http.MethodGet, "/v1/security-findings?"+query.Encode(), nil, &result); err != nil {
		return contract.SecurityFindingList{}, err
	}
	return result, nil
}

func (client *Client) ReviewFinding(ctx context.Context, input contract.ReviewFindingRequest) (contract.HumanReview, error) {
	var result contract.HumanReview
	path := "/v1/security-findings/" + url.PathEscape(strings.TrimSpace(input.FindingID)) + "/review"
	if err := client.request(ctx, http.MethodPost, path, input, &result); err != nil {
		return contract.HumanReview{}, err
	}
	return result, nil
}

func (client *Client) CreateSecurityFeedback(ctx context.Context, input contract.CreateSecurityFeedbackRequest) (contract.SecurityFeedback, error) {
	var result contract.SecurityFeedback
	if err := client.request(ctx, http.MethodPost, "/v1/security-feedback", input, &result); err != nil {
		return contract.SecurityFeedback{}, err
	}
	return result, nil
}

func (client *Client) CreatePolicyRelease(ctx context.Context, input contract.CreatePolicyReleaseRequest) (contract.PolicyRelease, error) {
	var result contract.PolicyRelease
	if err := client.request(ctx, http.MethodPost, "/v1/policy-releases", input, &result); err != nil {
		return contract.PolicyRelease{}, err
	}
	return result, nil
}

func (client *Client) ListPolicyReleases(ctx context.Context, tenantID string) (contract.PolicyReleaseList, error) {
	var result contract.PolicyReleaseList
	path := "/v1/policy-releases?tenant_id=" + url.QueryEscape(strings.TrimSpace(tenantID))
	if err := client.request(ctx, http.MethodGet, path, nil, &result); err != nil {
		return contract.PolicyReleaseList{}, err
	}
	return result, nil
}

func (client *Client) ActivatePolicyRelease(ctx context.Context, releaseID string, input contract.ActivatePolicyReleaseRequest) (contract.PolicyRelease, error) {
	var result contract.PolicyRelease
	path := "/v1/policy-releases/" + url.PathEscape(strings.TrimSpace(releaseID)) + "/activate"
	if err := client.request(ctx, http.MethodPost, path, input, &result); err != nil {
		return contract.PolicyRelease{}, err
	}
	return result, nil
}

func (client *Client) DeactivatePolicyRelease(ctx context.Context, releaseID string, input contract.DeactivatePolicyReleaseRequest) (contract.PolicyRelease, error) {
	var result contract.PolicyRelease
	path := "/v1/policy-releases/" + url.PathEscape(strings.TrimSpace(releaseID)) + "/deactivate"
	if err := client.request(ctx, http.MethodPost, path, input, &result); err != nil {
		return contract.PolicyRelease{}, err
	}
	return result, nil
}

func (client *Client) CreateDetectorRelease(ctx context.Context, input contract.CreateDetectorReleaseRequest) (contract.DetectorRelease, error) {
	var result contract.DetectorRelease
	if err := client.request(ctx, http.MethodPost, "/v1/detector-releases", input, &result); err != nil {
		return contract.DetectorRelease{}, err
	}
	return result, nil
}

func (client *Client) ListDetectorReleases(ctx context.Context, tenantID string) (contract.DetectorReleaseList, error) {
	var result contract.DetectorReleaseList
	path := "/v1/detector-releases?tenant_id=" + url.QueryEscape(strings.TrimSpace(tenantID))
	if err := client.request(ctx, http.MethodGet, path, nil, &result); err != nil {
		return contract.DetectorReleaseList{}, err
	}
	return result, nil
}

func (client *Client) ActivateDetectorRelease(ctx context.Context, releaseID string, input contract.ActivatePolicyReleaseRequest) (contract.DetectorRelease, error) {
	var result contract.DetectorRelease
	path := "/v1/detector-releases/" + url.PathEscape(strings.TrimSpace(releaseID)) + "/activate"
	if err := client.request(ctx, http.MethodPost, path, input, &result); err != nil {
		return contract.DetectorRelease{}, err
	}
	return result, nil
}

func (client *Client) DeactivateDetectorRelease(ctx context.Context, releaseID string, input contract.DeactivatePolicyReleaseRequest) (contract.DetectorRelease, error) {
	var result contract.DetectorRelease
	path := "/v1/detector-releases/" + url.PathEscape(strings.TrimSpace(releaseID)) + "/deactivate"
	if err := client.request(ctx, http.MethodPost, path, input, &result); err != nil {
		return contract.DetectorRelease{}, err
	}
	return result, nil
}

func (client *Client) request(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, client.endpoint+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+client.token)
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		var failure contract.ErrorResponse
		if decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&failure); decodeErr == nil && failure.Code != "" && failure.Message != "" {
			return &ResponseError{Status: response.StatusCode, Code: failure.Code, Message: failure.Message}
		}
		return &ResponseError{Status: response.StatusCode, Code: "guard.response_invalid", Message: "Guard returned an unreadable error response"}
	}
	return json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(output)
}

func sameActions(actual, expected []contract.DispositionAction) bool {
	if len(actual) != len(expected) {
		return false
	}
	for index := range actual {
		if actual[index] != expected[index] {
			return false
		}
	}
	return true
}
