package avp

import (
	"strings"
	"testing"
	"time"
)

func TestDiscover(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	response := client.Discover()

	if response.Version != "0.1.0" {
		t.Errorf("Expected version 0.1.0, got %s", response.Version)
	}

	if response.Conformance != ConformanceLevelFull {
		t.Errorf("Expected conformance full, got %s", response.Conformance)
	}

	if len(response.Backends) != 1 {
		t.Errorf("Expected 1 backend, got %d", len(response.Backends))
	}
}

func TestAuthenticate(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, err := client.Authenticate(AuthenticateOptions{})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if !strings.HasPrefix(session.SessionID, "avp_sess_") {
		t.Errorf("Expected session ID to start with avp_sess_, got %s", session.SessionID)
	}

	if session.Workspace != "default" {
		t.Errorf("Expected workspace default, got %s", session.Workspace)
	}
}

func TestAuthenticateWithWorkspace(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, err := client.Authenticate(AuthenticateOptions{
		Workspace: "test-workspace",
	})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if session.Workspace != "test-workspace" {
		t.Errorf("Expected workspace test-workspace, got %s", session.Workspace)
	}
}

func TestAuthenticateTerminate(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	_, err := client.Authenticate(AuthenticateOptions{
		AuthMethod: AuthMethodTerminate,
		AuthData:   map[string]string{"session_id": session.SessionID},
	})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	// Session should be terminated
	_, err = client.Store(session.SessionID, "test", []byte("value"), nil)
	if !IsSessionNotFound(err) {
		t.Errorf("Expected session not found error, got %v", err)
	}
}

func TestStore(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	response, err := client.Store(session.SessionID, "api_key", []byte("secret123"), nil)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if response.Name != "api_key" {
		t.Errorf("Expected name api_key, got %s", response.Name)
	}

	if !response.Created {
		t.Errorf("Expected created to be true")
	}

	if response.Version != 1 {
		t.Errorf("Expected version 1, got %d", response.Version)
	}
}

func TestStoreUpdate(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	client.Store(session.SessionID, "api_key", []byte("secret123"), nil)
	response, _ := client.Store(session.SessionID, "api_key", []byte("secret456"), nil)

	if response.Created {
		t.Errorf("Expected created to be false")
	}

	if response.Version != 2 {
		t.Errorf("Expected version 2, got %d", response.Version)
	}
}

func TestStoreInvalidName(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	_, err := client.Store(session.SessionID, "123invalid", []byte("value"), nil)
	if err == nil {
		t.Errorf("Expected error for invalid name")
	}
}

func TestRetrieve(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})
	client.Store(session.SessionID, "api_key", []byte("secret123"), nil)

	response, err := client.Retrieve(session.SessionID, "api_key", nil)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if string(response.Value) != "secret123" {
		t.Errorf("Expected value secret123, got %s", string(response.Value))
	}
}

func TestRetrieveNotFound(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	_, err := client.Retrieve(session.SessionID, "nonexistent", nil)
	if !IsSecretNotFound(err) {
		t.Errorf("Expected secret not found error, got %v", err)
	}
}

func TestDelete(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})
	client.Store(session.SessionID, "api_key", []byte("secret"), nil)

	response, err := client.Delete(session.SessionID, "api_key")
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if !response.Deleted {
		t.Errorf("Expected deleted to be true")
	}

	// Verify it's gone
	_, err = client.Retrieve(session.SessionID, "api_key", nil)
	if !IsSecretNotFound(err) {
		t.Errorf("Expected secret not found error, got %v", err)
	}
}

func TestDeleteNonexistent(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	response, _ := client.Delete(session.SessionID, "nonexistent")
	if response.Deleted {
		t.Errorf("Expected deleted to be false")
	}
}

func TestListSecrets(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})
	client.Store(session.SessionID, "key1", []byte("v1"), nil)
	client.Store(session.SessionID, "key2", []byte("v2"), nil)
	client.Store(session.SessionID, "key3", []byte("v3"), nil)

	response, err := client.ListSecrets(session.SessionID, nil)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if len(response.Secrets) != 3 {
		t.Errorf("Expected 3 secrets, got %d", len(response.Secrets))
	}
}

func TestListSecretsWithLabels(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})
	client.Store(session.SessionID, "key1", []byte("v1"), &StoreOptions{
		Labels: map[string]string{"env": "prod"},
	})
	client.Store(session.SessionID, "key2", []byte("v2"), &StoreOptions{
		Labels: map[string]string{"env": "dev"},
	})

	response, _ := client.ListSecrets(session.SessionID, &ListOptions{
		FilterLabels: map[string]string{"env": "prod"},
	})

	if len(response.Secrets) != 1 {
		t.Errorf("Expected 1 secret, got %d", len(response.Secrets))
	}

	if response.Secrets[0].Name != "key1" {
		t.Errorf("Expected name key1, got %s", response.Secrets[0].Name)
	}
}

func TestRotate(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})
	client.Store(session.SessionID, "api_key", []byte("old_value"), nil)

	response, err := client.Rotate(session.SessionID, "api_key", []byte("new_value"))
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}

	if response.Version != 2 {
		t.Errorf("Expected version 2, got %d", response.Version)
	}

	// Verify value changed
	retrieveResponse, _ := client.Retrieve(session.SessionID, "api_key", nil)
	if string(retrieveResponse.Value) != "new_value" {
		t.Errorf("Expected new_value, got %s", string(retrieveResponse.Value))
	}
}

func TestRotateNonexistent(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	_, err := client.Rotate(session.SessionID, "nonexistent", []byte("value"))
	if !IsSecretNotFound(err) {
		t.Errorf("Expected secret not found error, got %v", err)
	}
}

func TestWorkspaceIsolation(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session1, _ := client.Authenticate(AuthenticateOptions{Workspace: "workspace1"})
	session2, _ := client.Authenticate(AuthenticateOptions{Workspace: "workspace2"})

	client.Store(session1.SessionID, "shared_name", []byte("value1"), nil)
	client.Store(session2.SessionID, "shared_name", []byte("value2"), nil)

	response1, _ := client.Retrieve(session1.SessionID, "shared_name", nil)
	response2, _ := client.Retrieve(session2.SessionID, "shared_name", nil)

	if string(response1.Value) != "value1" {
		t.Errorf("Expected value1, got %s", string(response1.Value))
	}

	if string(response2.Value) != "value2" {
		t.Errorf("Expected value2, got %s", string(response2.Value))
	}
}

func TestExpiration(t *testing.T) {
	backend := NewMemoryBackend()
	client := NewClient(backend)

	session, _ := client.Authenticate(AuthenticateOptions{})

	// Store with expiration in the past
	pastTime := time.Now().Add(-time.Hour)
	client.Store(session.SessionID, "expired_key", []byte("value"), &StoreOptions{
		ExpiresAt: &pastTime,
	})

	_, err := client.Retrieve(session.SessionID, "expired_key", nil)
	if !IsSecretNotFound(err) {
		t.Errorf("Expected secret not found error for expired secret, got %v", err)
	}
}

func TestValidateSecretName(t *testing.T) {
	validNames := []string{"api_key", "API_KEY", "myKey123", "key.name", "key-name"}
	for _, name := range validNames {
		if !ValidateSecretName(name) {
			t.Errorf("Expected %s to be valid", name)
		}
	}

	invalidNames := []string{"", "123key", "_key", "key with spaces"}
	for _, name := range invalidNames {
		if ValidateSecretName(name) {
			t.Errorf("Expected %s to be invalid", name)
		}
	}
}

func TestValidateWorkspaceID(t *testing.T) {
	validIDs := []string{"default", "my-project", "project/subproject"}
	for _, id := range validIDs {
		if !ValidateWorkspaceID(id) {
			t.Errorf("Expected %s to be valid", id)
		}
	}

	invalidIDs := []string{"", "/leading_slash"}
	for _, id := range invalidIDs {
		if ValidateWorkspaceID(id) {
			t.Errorf("Expected %s to be invalid", id)
		}
	}
}
