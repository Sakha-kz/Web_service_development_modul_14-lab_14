package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestJWTMiddleware(t *testing.T) {
	a := app{secret: []byte("test-only-secret-32-bytes-minimum")}
	now := time.Now()
	user := User{ID: 12, Role: roleUser}
	fresh, err := a.issueToken(user, now)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := a.issueToken(user, now.Add(-tokenTTL-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := (app{secret: []byte("different-test-secret-32-bytes-minimum")}).issueToken(user, now)
	if err != nil {
		t.Fatal(err)
	}

	handler := a.authenticate(func(w http.ResponseWriter, r *http.Request) {
		if got := currentUser(r); got.ID != user.ID || got.Role != user.Role {
			t.Errorf("principal = %+v", got)
		}
		w.WriteHeader(204)
	})
	for _, tc := range []struct {
		name, header string
		status       int
	}{
		{"missing", "", 401}, {"malformed", "Bearer invalid", 401},
		{"expired", "Bearer " + expired, 401}, {"wrong signature", "Bearer " + foreign, 401},
		{"wrong auth scheme", "Basic " + fresh, 401}, {"valid", "Bearer " + fresh, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/", nil)
			if tc.header != "" {
				request.Header.Set("Authorization", tc.header)
			}
			response := httptest.NewRecorder()
			handler(response, request)
			if response.Code != tc.status {
				t.Fatalf("status %d, want %d", response.Code, tc.status)
			}
		})
	}
}
