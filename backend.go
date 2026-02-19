package avp

import (
	"time"
)

// StoreResult contains the result of a store operation.
type StoreResult struct {
	Created bool
	Version int
}

// RetrieveResult contains the result of a retrieve operation.
type RetrieveResult struct {
	Value   []byte
	Version int
}

// ListResult contains the result of a list operation.
type ListResult struct {
	Secrets []Secret
	Cursor  string
}

// BackendBase defines the interface for AVP backends.
type BackendBase interface {
	// BackendType returns the backend type.
	BackendType() BackendType

	// BackendID returns a unique backend identifier.
	BackendID() string

	// Capabilities returns backend capabilities.
	Capabilities() Capabilities

	// Limits returns backend limits.
	Limits() Limits

	// GetDescriptor returns the backend descriptor.
	GetDescriptor() Backend

	// GetInfo returns backend-specific information.
	GetInfo() map[string]string

	// Store stores a secret.
	Store(workspace, name string, value []byte, labels map[string]string, expiresAt *time.Time) (*StoreResult, error)

	// Retrieve retrieves a secret value.
	Retrieve(workspace, name string, version *int) (*RetrieveResult, error)

	// Delete deletes a secret.
	Delete(workspace, name string) (bool, error)

	// ListSecrets lists secrets in a workspace.
	ListSecrets(workspace string, filterLabels map[string]string, cursor string, limit int) (*ListResult, error)

	// GetMetadata gets secret metadata without the value.
	GetMetadata(workspace, name string) (*SecretMetadata, error)

	// Rotate rotates a secret value.
	Rotate(workspace, name string, newValue []byte) (int, error)

	// Close closes the backend and releases resources.
	Close() error
}
