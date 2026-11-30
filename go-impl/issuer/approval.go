package issuer

import "errors"

var (
	errApprovalRequired       = errors.New("explicit approval for this interaction required")
	errApprovalForbidden      = errors.New("approver is not entitled to approve for the subject")
	errApprovalAuthentication = errors.New("approver authentication does not satisfy the retained request")
)

// approvalResolution records an independently authenticated decision bound to
// a retained interaction. It is not a request DTO or an authorization result.
type approvalResolution struct {
	issuer        *Issuer
	interactionID string
	approver      string
	acr           string
	authTime      int64
	decision      string
}

// requireApproval checks one prerequisite only. pendingID comes from the
// issuer's pending interaction, not the requester. Success does not check
// approver entitlement, derive authority, or admit a Mission record.
func requireApproval(pendingID string, resolved *approvalResolution) error {
	if pendingID == "" || resolved == nil || resolved.interactionID != pendingID ||
		resolved.approver == "" || resolved.decision != "approve" {
		return errApprovalRequired
	}
	return nil
}
