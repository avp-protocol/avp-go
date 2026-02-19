package avp

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const (
	// Version is the AVP protocol version.
	Version = "0.1.0"
	// DefaultTTL is the default session TTL in seconds.
	DefaultTTL int64 = 3600
)

// Client is the main AVP client.
type Client struct {
	backend  BackendBase
	sessions map[string]*Session
	mu       sync.RWMutex
}

// NewClient creates a new AVP client with the given backend.
func NewClient(backend BackendBase) *Client {
	return &Client{
		backend:  backend,
		sessions: make(map[string]*Session),
	}
}

// Discover queries vault capabilities (DISCOVER operation).
func (c *Client) Discover() *DiscoverResponse {
	return &DiscoverResponse{
		Version:       Version,
		Conformance:   ConformanceLevelFull,
		Backends:      []Backend{c.backend.GetDescriptor()},
		ActiveBackend: c.backend.BackendID(),
		Capabilities:  c.backend.Capabilities(),
		AuthMethods:   []AuthMethod{AuthMethodNone, AuthMethodToken},
		Limits:        c.backend.Limits(),
	}
}

// Authenticate establishes a session (AUTHENTICATE operation).
func (c *Client) Authenticate(opts AuthenticateOptions) (*Session, error) {
	workspace := opts.Workspace
	if workspace == "" {
		workspace = "default"
	}

	agentID := opts.AgentID
	if agentID == "" {
		agentID = "avp-go"
	}

	// Validate workspace
	if !ValidateWorkspaceID(workspace) {
		return nil, NewInvalidWorkspaceError(workspace)
	}

	// Handle termination
	if opts.AuthMethod == AuthMethodTerminate {
		if sessionID, ok := opts.AuthData["session_id"]; ok {
			c.mu.Lock()
			delete(c.sessions, sessionID)
			c.mu.Unlock()

			return &Session{
				SessionID:  sessionID,
				Workspace:  workspace,
				Backend:    c.backend.BackendID(),
				AgentID:    agentID,
				CreatedAt:  time.Now().UTC(),
				ExpiresAt:  time.Now().UTC(),
				TTLSeconds: 0,
			}, nil
		}
		return nil, &AVPError{
			Code:    ErrCodeAuthenticationFailed,
			Message: "session_id required for termination",
		}
	}

	// Create a new session
	ttl := opts.RequestedTTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	maxTTL := c.backend.Limits().MaxSessionTTLSeconds
	if ttl > maxTTL {
		ttl = maxTTL
	}

	now := time.Now().UTC()
	sessionID := "avp_sess_" + generateToken(24)

	session := &Session{
		SessionID:  sessionID,
		Workspace:  workspace,
		Backend:    c.backend.BackendID(),
		AgentID:    agentID,
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Duration(ttl) * time.Second),
		TTLSeconds: ttl,
	}

	c.mu.Lock()
	c.sessions[sessionID] = session
	c.mu.Unlock()

	return session, nil
}

func (c *Client) validateSession(sessionID string) (*Session, error) {
	c.mu.RLock()
	session, ok := c.sessions[sessionID]
	c.mu.RUnlock()

	if !ok {
		return nil, NewSessionNotFoundError(sessionID)
	}

	if session.IsExpired() {
		c.mu.Lock()
		delete(c.sessions, sessionID)
		c.mu.Unlock()
		return nil, ErrSessionExpired
	}

	return session, nil
}

// Store stores a secret (STORE operation).
func (c *Client) Store(sessionID, name string, value []byte, opts *StoreOptions) (*StoreResponse, error) {
	session, err := c.validateSession(sessionID)
	if err != nil {
		return nil, err
	}

	// Validate name
	if !ValidateSecretName(name) {
		return nil, NewInvalidNameError(name)
	}

	// Validate value size
	if len(value) > c.backend.Limits().MaxSecretValueLength {
		return nil, NewValueTooLargeError(c.backend.Limits().MaxSecretValueLength)
	}

	var labels map[string]string
	var expiresAt *time.Time
	if opts != nil {
		labels = opts.Labels
		expiresAt = opts.ExpiresAt
	}

	result, err := c.backend.Store(session.Workspace, name, value, labels, expiresAt)
	if err != nil {
		return nil, err
	}

	return &StoreResponse{
		Name:    name,
		Backend: c.backend.BackendID(),
		Created: result.Created,
		Version: result.Version,
	}, nil
}

// Retrieve retrieves a secret (RETRIEVE operation).
func (c *Client) Retrieve(sessionID, name string, version *int) (*RetrieveResponse, error) {
	session, err := c.validateSession(sessionID)
	if err != nil {
		return nil, err
	}

	result, err := c.backend.Retrieve(session.Workspace, name, version)
	if err != nil {
		return nil, err
	}

	return &RetrieveResponse{
		Name:     name,
		Value:    result.Value,
		Encoding: "utf8",
		Backend:  c.backend.BackendID(),
		Version:  result.Version,
	}, nil
}

// Delete deletes a secret (DELETE operation).
func (c *Client) Delete(sessionID, name string) (*DeleteResponse, error) {
	session, err := c.validateSession(sessionID)
	if err != nil {
		return nil, err
	}

	deleted, err := c.backend.Delete(session.Workspace, name)
	if err != nil {
		return nil, err
	}

	return &DeleteResponse{
		Name:    name,
		Deleted: deleted,
	}, nil
}

// ListSecrets lists secrets (LIST operation).
func (c *Client) ListSecrets(sessionID string, opts *ListOptions) (*ListResponse, error) {
	session, err := c.validateSession(sessionID)
	if err != nil {
		return nil, err
	}

	var filterLabels map[string]string
	var cursor string
	limit := 100

	if opts != nil {
		filterLabels = opts.FilterLabels
		cursor = opts.Cursor
		if opts.Limit > 0 {
			limit = opts.Limit
		}
	}

	result, err := c.backend.ListSecrets(session.Workspace, filterLabels, cursor, limit)
	if err != nil {
		return nil, err
	}

	return &ListResponse{
		Secrets: result.Secrets,
		Cursor:  result.Cursor,
		HasMore: result.Cursor != "",
	}, nil
}

// Rotate rotates a secret (ROTATE operation).
func (c *Client) Rotate(sessionID, name string, newValue []byte) (*RotateResponse, error) {
	session, err := c.validateSession(sessionID)
	if err != nil {
		return nil, err
	}

	version, err := c.backend.Rotate(session.Workspace, name, newValue)
	if err != nil {
		return nil, err
	}

	return &RotateResponse{
		Name:      name,
		Backend:   c.backend.BackendID(),
		Version:   version,
		RotatedAt: time.Now().UTC(),
	}, nil
}

// Close closes the client and releases resources.
func (c *Client) Close() error {
	c.mu.Lock()
	c.sessions = make(map[string]*Session)
	c.mu.Unlock()
	return c.backend.Close()
}

func generateToken(length int) string {
	b := make([]byte, length)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)[:length]
}
