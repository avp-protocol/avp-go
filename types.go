// Package avp provides the Agent Vault Protocol SDK for Go.
package avp

import (
	"regexp"
	"time"
)

// BackendType represents the type of backend storage.
type BackendType string

const (
	BackendTypeFile     BackendType = "file"
	BackendTypeKeychain BackendType = "keychain"
	BackendTypeHardware BackendType = "hardware"
	BackendTypeRemote   BackendType = "remote"
	BackendTypeMemory   BackendType = "memory"
)

// AuthMethod represents an authentication method.
type AuthMethod string

const (
	AuthMethodNone      AuthMethod = "none"
	AuthMethodPin       AuthMethod = "pin"
	AuthMethodToken     AuthMethod = "token"
	AuthMethodMTLS      AuthMethod = "mtls"
	AuthMethodOS        AuthMethod = "os"
	AuthMethodTerminate AuthMethod = "terminate"
)

// ConformanceLevel represents the protocol conformance level.
type ConformanceLevel string

const (
	ConformanceLevelCore     ConformanceLevel = "core"
	ConformanceLevelFull     ConformanceLevel = "full"
	ConformanceLevelHardware ConformanceLevel = "hardware"
)

// RotationPolicy defines secret rotation configuration.
type RotationPolicy struct {
	IntervalSeconds int64     `json:"interval_seconds"`
	Strategy        string    `json:"strategy"` // "generate" or "notify"
	LastRotatedAt   time.Time `json:"last_rotated_at,omitempty"`
}

// SecretMetadata contains non-sensitive metadata about a secret.
type SecretMetadata struct {
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	Backend        BackendType       `json:"backend"`
	Version        int               `json:"version"`
	Labels         map[string]string `json:"labels"`
	ExpiresAt      *time.Time        `json:"expires_at,omitempty"`
	RotationPolicy *RotationPolicy   `json:"rotation_policy,omitempty"`
}

// Secret represents a credential stored in the vault.
type Secret struct {
	Name      string          `json:"name"`
	Workspace string          `json:"workspace"`
	Metadata  *SecretMetadata `json:"metadata"`
	Value     []byte          `json:"value,omitempty"` // Only populated on RETRIEVE
}

// Session represents an authenticated context for AVP operations.
type Session struct {
	SessionID  string    `json:"session_id"`
	Workspace  string    `json:"workspace"`
	Backend    string    `json:"backend"`
	AgentID    string    `json:"agent_id"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	TTLSeconds int64     `json:"ttl_seconds"`
}

// IsExpired checks if the session has expired.
func (s *Session) IsExpired() bool {
	return time.Now().After(s.ExpiresAt)
}

// IsValid checks if the session is still valid.
func (s *Session) IsValid() bool {
	return !s.IsExpired()
}

// Backend describes a backend.
type Backend struct {
	Type   BackendType       `json:"type"`
	ID     string            `json:"id"`
	Status string            `json:"status"` // "available", "unavailable", "locked"
	Info   map[string]string `json:"info"`
}

// Capabilities describes vault capability flags.
type Capabilities struct {
	Attestation      bool `json:"attestation"`
	Rotation         bool `json:"rotation"`
	Injection        bool `json:"injection"`
	Audit            bool `json:"audit"`
	Migration        bool `json:"migration"`
	ImplicitSessions bool `json:"implicit_sessions"`
	Expiration       bool `json:"expiration"`
	Versioning       bool `json:"versioning"`
}

// DefaultCapabilities returns default capabilities.
func DefaultCapabilities() Capabilities {
	return Capabilities{
		Attestation:      false,
		Rotation:         false,
		Injection:        false,
		Audit:            true,
		Migration:        false,
		ImplicitSessions: false,
		Expiration:       true,
		Versioning:       false,
	}
}

// Limits describes operational limits.
type Limits struct {
	MaxSecretNameLength     int   `json:"max_secret_name_length"`
	MaxSecretValueLength    int   `json:"max_secret_value_length"`
	MaxLabelsPerSecret      int   `json:"max_labels_per_secret"`
	MaxSecretsPerWorkspace  int   `json:"max_secrets_per_workspace"`
	MaxSessionTTLSeconds    int64 `json:"max_session_ttl_seconds"`
}

// DefaultLimits returns default limits.
func DefaultLimits() Limits {
	return Limits{
		MaxSecretNameLength:    255,
		MaxSecretValueLength:   65536,
		MaxLabelsPerSecret:     64,
		MaxSecretsPerWorkspace: 1000,
		MaxSessionTTLSeconds:   86400,
	}
}

// DiscoverResponse is the response from DISCOVER operation.
type DiscoverResponse struct {
	Version       string           `json:"version"`
	Conformance   ConformanceLevel `json:"conformance"`
	Backends      []Backend        `json:"backends"`
	ActiveBackend string           `json:"active_backend"`
	Capabilities  Capabilities     `json:"capabilities"`
	AuthMethods   []AuthMethod     `json:"auth_methods"`
	Limits        Limits           `json:"limits"`
}

// StoreResponse is the response from STORE operation.
type StoreResponse struct {
	Name    string `json:"name"`
	Backend string `json:"backend"`
	Created bool   `json:"created"`
	Version int    `json:"version"`
}

// RetrieveResponse is the response from RETRIEVE operation.
type RetrieveResponse struct {
	Name     string `json:"name"`
	Value    []byte `json:"value"`
	Encoding string `json:"encoding"`
	Backend  string `json:"backend"`
	Version  int    `json:"version"`
}

// DeleteResponse is the response from DELETE operation.
type DeleteResponse struct {
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
}

// ListResponse is the response from LIST operation.
type ListResponse struct {
	Secrets []Secret `json:"secrets"`
	Cursor  string   `json:"cursor,omitempty"`
	HasMore bool     `json:"has_more"`
}

// RotateResponse is the response from ROTATE operation.
type RotateResponse struct {
	Name      string    `json:"name"`
	Backend   string    `json:"backend"`
	Version   int       `json:"version"`
	RotatedAt time.Time `json:"rotated_at"`
}

// AuthenticateOptions contains options for authentication.
type AuthenticateOptions struct {
	Workspace    string
	AgentID      string
	AuthMethod   AuthMethod
	AuthData     map[string]string
	RequestedTTL int64
}

// StoreOptions contains options for storing secrets.
type StoreOptions struct {
	Labels    map[string]string
	ExpiresAt *time.Time
}

// ListOptions contains options for listing secrets.
type ListOptions struct {
	FilterLabels map[string]string
	Cursor       string
	Limit        int
}

var (
	secretNamePattern   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.\-]{0,254}$`)
	workspaceIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.\-/]{0,254}$`)
)

// ValidateSecretName validates a secret name according to AVP spec.
func ValidateSecretName(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	return secretNamePattern.MatchString(name)
}

// ValidateWorkspaceID validates a workspace ID according to AVP spec.
func ValidateWorkspaceID(workspaceID string) bool {
	if workspaceID == "" || len(workspaceID) > 255 {
		return false
	}
	return workspaceIDPattern.MatchString(workspaceID)
}
