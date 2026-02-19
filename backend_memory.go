package avp

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

type storedSecret struct {
	value    []byte
	metadata *SecretMetadata
}

// MemoryBackend is an in-memory backend for testing and development.
// WARNING: Secrets are stored in plaintext in memory.
// Do not use in production.
type MemoryBackend struct {
	backendID string
	secrets   map[string]map[string]*storedSecret
	mu        sync.RWMutex
}

// NewMemoryBackend creates a new memory backend.
func NewMemoryBackend() *MemoryBackend {
	return NewMemoryBackendWithID("memory-0")
}

// NewMemoryBackendWithID creates a new memory backend with a custom ID.
func NewMemoryBackendWithID(id string) *MemoryBackend {
	return &MemoryBackend{
		backendID: id,
		secrets:   make(map[string]map[string]*storedSecret),
	}
}

// BackendType returns the backend type.
func (m *MemoryBackend) BackendType() BackendType {
	return BackendTypeMemory
}

// BackendID returns the backend ID.
func (m *MemoryBackend) BackendID() string {
	return m.backendID
}

// Capabilities returns backend capabilities.
func (m *MemoryBackend) Capabilities() Capabilities {
	return Capabilities{
		Attestation:      false,
		Rotation:         true,
		Injection:        false,
		Audit:            true,
		Migration:        false,
		ImplicitSessions: true,
		Expiration:       true,
		Versioning:       true,
	}
}

// Limits returns backend limits.
func (m *MemoryBackend) Limits() Limits {
	return Limits{
		MaxSecretNameLength:    255,
		MaxSecretValueLength:   65536,
		MaxLabelsPerSecret:     64,
		MaxSecretsPerWorkspace: 10000,
		MaxSessionTTLSeconds:   86400,
	}
}

// GetDescriptor returns the backend descriptor.
func (m *MemoryBackend) GetDescriptor() Backend {
	return Backend{
		Type:   m.BackendType(),
		ID:     m.BackendID(),
		Status: "available",
		Info:   m.GetInfo(),
	}
}

// GetInfo returns backend-specific information.
func (m *MemoryBackend) GetInfo() map[string]string {
	return map[string]string{
		"type":    "memory",
		"warning": "In-memory storage - data lost on restart",
	}
}

// Store stores a secret.
func (m *MemoryBackend) Store(workspace, name string, value []byte, labels map[string]string, expiresAt *time.Time) (*StoreResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.secrets[workspace] == nil {
		m.secrets[workspace] = make(map[string]*storedSecret)
	}

	ws := m.secrets[workspace]
	now := time.Now().UTC()
	existing := ws[name]
	created := existing == nil

	var version int
	var createdAt time.Time

	if created {
		version = 1
		createdAt = now
	} else {
		version = existing.metadata.Version + 1
		createdAt = existing.metadata.CreatedAt
	}

	if labels == nil {
		labels = make(map[string]string)
	}

	// Copy value to prevent external modifications
	valueCopy := make([]byte, len(value))
	copy(valueCopy, value)

	metadata := &SecretMetadata{
		CreatedAt: createdAt,
		UpdatedAt: now,
		Backend:   BackendTypeMemory,
		Version:   version,
		Labels:    labels,
		ExpiresAt: expiresAt,
	}

	ws[name] = &storedSecret{
		value:    valueCopy,
		metadata: metadata,
	}

	return &StoreResult{Created: created, Version: version}, nil
}

// Retrieve retrieves a secret value.
func (m *MemoryBackend) Retrieve(workspace, name string, version *int) (*RetrieveResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ws := m.secrets[workspace]
	if ws == nil {
		return nil, NewSecretNotFoundError(name)
	}

	secret := ws[name]
	if secret == nil {
		return nil, NewSecretNotFoundError(name)
	}

	// Check expiration
	if secret.metadata.ExpiresAt != nil && time.Now().After(*secret.metadata.ExpiresAt) {
		return nil, NewSecretNotFoundError(name)
	}

	// Version check
	if version != nil && *version != secret.metadata.Version {
		return nil, NewSecretNotFoundError(name)
	}

	// Copy value to prevent external modifications
	valueCopy := make([]byte, len(secret.value))
	copy(valueCopy, secret.value)

	return &RetrieveResult{
		Value:   valueCopy,
		Version: secret.metadata.Version,
	}, nil
}

// Delete deletes a secret.
func (m *MemoryBackend) Delete(workspace, name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ws := m.secrets[workspace]
	if ws == nil {
		return false, nil
	}

	secret := ws[name]
	if secret == nil {
		return false, nil
	}

	// Zero out the value before deleting
	for i := range secret.value {
		secret.value[i] = 0
	}

	delete(ws, name)
	return true, nil
}

// ListSecrets lists secrets in a workspace.
func (m *MemoryBackend) ListSecrets(workspace string, filterLabels map[string]string, cursor string, limit int) (*ListResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ws := m.secrets[workspace]
	if ws == nil {
		return &ListResult{Secrets: []Secret{}}, nil
	}

	now := time.Now()
	var secrets []Secret

	for name, stored := range ws {
		// Skip expired secrets
		if stored.metadata.ExpiresAt != nil && now.After(*stored.metadata.ExpiresAt) {
			continue
		}

		// Apply label filter
		if filterLabels != nil {
			match := true
			for k, v := range filterLabels {
				if stored.metadata.Labels[k] != v {
					match = false
					break
				}
			}
			if !match {
				continue
			}
		}

		secrets = append(secrets, Secret{
			Name:      name,
			Workspace: workspace,
			Metadata:  stored.metadata,
			// Never include value in LIST
		})
	}

	// Sort by name
	sort.Slice(secrets, func(i, j int) bool {
		return secrets[i].Name < secrets[j].Name
	})

	// Handle pagination
	start := 0
	if cursor != "" {
		if n, err := strconv.Atoi(cursor); err == nil {
			start = n
		}
	}

	if limit <= 0 {
		limit = 100
	}

	end := start + limit
	if end > len(secrets) {
		end = len(secrets)
	}

	page := secrets[start:end]
	var nextCursor string
	if end < len(secrets) {
		nextCursor = strconv.Itoa(end)
	}

	return &ListResult{
		Secrets: page,
		Cursor:  nextCursor,
	}, nil
}

// GetMetadata gets secret metadata without the value.
func (m *MemoryBackend) GetMetadata(workspace, name string) (*SecretMetadata, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ws := m.secrets[workspace]
	if ws == nil {
		return nil, NewSecretNotFoundError(name)
	}

	secret := ws[name]
	if secret == nil {
		return nil, NewSecretNotFoundError(name)
	}

	// Check expiration
	if secret.metadata.ExpiresAt != nil && time.Now().After(*secret.metadata.ExpiresAt) {
		return nil, NewSecretNotFoundError(name)
	}

	// Return a copy of metadata
	return &SecretMetadata{
		CreatedAt: secret.metadata.CreatedAt,
		UpdatedAt: secret.metadata.UpdatedAt,
		Backend:   secret.metadata.Backend,
		Version:   secret.metadata.Version,
		Labels:    secret.metadata.Labels,
		ExpiresAt: secret.metadata.ExpiresAt,
	}, nil
}

// Rotate rotates a secret value.
func (m *MemoryBackend) Rotate(workspace, name string, newValue []byte) (int, error) {
	// Verify secret exists
	if _, err := m.GetMetadata(workspace, name); err != nil {
		return 0, err
	}

	result, err := m.Store(workspace, name, newValue, nil, nil)
	if err != nil {
		return 0, err
	}

	return result.Version, nil
}

// Close closes the backend.
func (m *MemoryBackend) Close() error {
	return nil
}

// Clear clears all secrets (for testing).
func (m *MemoryBackend) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets = make(map[string]map[string]*storedSecret)
}
