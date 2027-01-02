package issuer

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"slices"
	"time"
)

const missionApprovalScope = "mission_approval"

var (
	errApprovalDecision            = errors.New("approval input must contain only an approve or deny decision")
	errApproverUnauthenticated     = errors.New("independent approver credential required")
	errApprovalInteractionMismatch = errors.New("approval target does not match active interaction")
)

// Registrations come only from trusted issuer configuration. authTime is the
// achieved authentication time in Unix seconds, not the decision time. Nil
// denotes missing context; an explicitly registered Unix epoch 0 is valid.
type serviceApproverRegistration struct {
	scopes        []string
	approver, acr string
	authTime      *int64
}

// Install only when headless adjudication is explicitly enabled, before use.
// Keys are SHA-256 verifiers of independently provisioned, high-entropy service
// tokens. Neither request input nor the agent credential registry populates it.
type approvalCredentials map[[sha256.Size]byte]serviceApproverRegistration

// resolvePendingApproval is the private headless decision boundary. activeID
// comes from trusted interaction machinery, never from the decision body or
// requestedID. serviceToken is the separately presented service credential.
// A resolution authenticates a decision, not entitlement or a Mission grant.
func (i *Issuer) resolvePendingApproval(activeID, requestedID, serviceToken string, body []byte, now time.Time) (*approvalResolution, error) {
	const maxDecisionBytes = 1024
	var input struct {
		Decision string `json:"decision"`
	}
	if len(body) > maxDecisionBytes || json.Unmarshal(body, &input, json.RejectUnknownMembers(true)) != nil ||
		(input.Decision != "approve" && input.Decision != "deny") {
		return nil, errApprovalDecision
	}
	resolved, err := i.authenticateApprover(serviceToken, now)
	if err != nil {
		return nil, err
	}
	if activeID == "" || activeID != requestedID {
		return nil, errApprovalInteractionMismatch
	}
	pending, err := i.lookupPending(activeID)
	if err != nil {
		return nil, err
	}
	resolved.interactionID = pending.id
	resolved.decision = input.Decision
	return resolved, nil
}

func (i *Issuer) authenticateApprover(serviceToken string, now time.Time) (*approvalResolution, error) {
	const maxServiceTokenBytes = 4096
	if len(i.approvalCredentials) == 0 || serviceToken == "" || len(serviceToken) > maxServiceTokenBytes {
		return nil, errApproverUnauthenticated
	}
	registration, ok := i.approvalCredentials[sha256.Sum256([]byte(serviceToken))]
	if !ok || !slices.Contains(registration.scopes, missionApprovalScope) || registration.approver == "" ||
		registration.acr == "" || registration.authTime == nil || *registration.authTime < 0 || *registration.authTime > now.Unix() {
		return nil, errApproverUnauthenticated
	}
	return &approvalResolution{
		issuer:   i,
		approver: registration.approver,
		acr:      registration.acr,
		authTime: *registration.authTime,
	}, nil
}
