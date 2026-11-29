package issuer

import "errors"

var errApprovalRequired = errors.New("explicit approval for this interaction required")

// approvalResolution is input from a trusted approval surface, not a request
// DTO. The surface must independently authenticate the approver and bind their
// decision to the immutable pending interaction before supplying this value.
// No Go producer of this input exists yet.
type approvalResolution struct {
	interactionID string
	approver      string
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
