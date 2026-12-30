package handler

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"go_jwt_auth/internal/domain"
	"go_jwt_auth/internal/security"
	"go_jwt_auth/internal/service"
	"go_jwt_auth/internal/validation"
)

type stubAuthService struct {
	result *service.AuthResult
	err    error
}

func (s *stubAuthService) Register(context.Context, service.RegisterInput) (*service.AuthResult, error) {
	return s.result, s.err
}

func (s *stubAuthService) Login(context.Context, string, string) (*service.AuthResult, error) {
	return s.result, s.err
}

func (s *stubAuthService) Refresh(context.Context, string) (*service.AuthResult, error) {
	return s.result, s.err
}

type stubUserService struct {
	user *domain.User
	err  error
}

func (s *stubUserService) GetByID(context.Context, uuid.UUID) (*domain.User, error) {
	return s.user, s.err
}

func (s *stubUserService) Delete(context.Context, uuid.UUID, uuid.UUID, domain.Role) error {
	return s.err
}

func newTestRouter(authSvc AuthService, userSvc UserService) (*security.TokenManager, http.Handler) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tokens := security.NewTokenManager("0123456789abcdef0123456789abcdef", "test", time.Minute, time.Hour)
	router := NewRouter(RouterDeps{
		Auth:   NewAuthHandler(authSvc, validation.New(), 1<<20, logger),
		Users:  NewUserHandler(userSvc, logger),
		Health: NewHealthHandler(nil, logger),
		Tokens: tokens,
		Logger: logger,
	})
	return tokens, router
}

func doRequest(router http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestRegisterValidationError(t *testing.T) {
	_, router := newTestRouter(&stubAuthService{}, &stubUserService{})

	rec := doRequest(router, http.MethodPost, "/api/v1/auth/register",
		`{"name":"A","email":"bad","password":"short"}`, "")

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnprocessableEntity)
	}
	var resp struct {
		Error struct {
			Code    string           `json:"code"`
			Details []map[string]any `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Error.Code != "validation_failed" {
		t.Errorf("code = %q, want validation_failed", resp.Error.Code)
	}
	if len(resp.Error.Details) != 3 {
		t.Errorf("details count = %d, want 3", len(resp.Error.Details))
	}
}

func TestRegisterRejectsUnknownField(t *testing.T) {
	_, router := newTestRouter(&stubAuthService{}, &stubUserService{})

	rec := doRequest(router, http.MethodPost, "/api/v1/auth/register",
		`{"name":"Fahim","email":"fahim@example.com","password":"password123","role":"admin"}`, "")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestLoginReturnsTokens(t *testing.T) {
	user := &domain.User{ID: uuid.New(), Name: "Fahim", Email: "fahim@example.com", Role: domain.RoleUser}
	authSvc := &stubAuthService{result: &service.AuthResult{
		User:   user,
		Tokens: service.TokenPair{AccessToken: "access-token", RefreshToken: "refresh-token", ExpiresIn: 900},
	}}
	_, router := newTestRouter(authSvc, &stubUserService{})

	rec := doRequest(router, http.MethodPost, "/api/v1/auth/login",
		`{"email":"fahim@example.com","password":"password123"}`, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var resp struct {
		User   domain.User `json:"user"`
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Tokens.AccessToken != "access-token" || resp.Tokens.RefreshToken != "refresh-token" {
		t.Errorf("unexpected tokens: %+v", resp.Tokens)
	}
	if resp.Tokens.TokenType != "Bearer" || resp.Tokens.ExpiresIn != 900 {
		t.Errorf("unexpected token metadata: %+v", resp.Tokens)
	}
	if resp.User.Email != "fahim@example.com" {
		t.Errorf("user email = %q", resp.User.Email)
	}
}

func TestProtectedRoutesRequireAuth(t *testing.T) {
	_, router := newTestRouter(&stubAuthService{}, &stubUserService{})

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/users/me"},
		{http.MethodGet, "/api/v1/users/" + uuid.NewString()},
		{http.MethodDelete, "/api/v1/users/" + uuid.NewString()},
	}
	for _, rt := range routes {
		rec := doRequest(router, rt.method, rt.path, "", "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s status = %d, want 401", rt.method, rt.path, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s %s missing WWW-Authenticate header", rt.method, rt.path)
		}
	}
}

func TestMeReturnsAuthorizedUser(t *testing.T) {
	user := &domain.User{ID: uuid.New(), Name: "Fahim", Email: "fahim@example.com", Role: domain.RoleUser}
	tokens, router := newTestRouter(&stubAuthService{}, &stubUserService{user: user})

	accessToken, err := tokens.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	rec := doRequest(router, http.MethodGet, "/api/v1/users/me", "", accessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password_hash") {
		t.Error("response must not contain password_hash")
	}
}

func TestUserRoutesEnforceOwnership(t *testing.T) {
	user := &domain.User{ID: uuid.New(), Name: "Fahim", Email: "fahim@example.com", Role: domain.RoleUser}
	tokens, router := newTestRouter(&stubAuthService{}, &stubUserService{user: user})

	accessToken, err := tokens.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}

	if rec := doRequest(router, http.MethodGet, "/api/v1/users/"+user.ID.String(), "", accessToken); rec.Code != http.StatusOK {
		t.Errorf("self lookup status = %d, want 200", rec.Code)
	}
	if rec := doRequest(router, http.MethodGet, "/api/v1/users/"+uuid.NewString(), "", accessToken); rec.Code != http.StatusForbidden {
		t.Errorf("other user lookup status = %d, want 403", rec.Code)
	}
	if rec := doRequest(router, http.MethodGet, "/api/v1/users/not-a-uuid", "", accessToken); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid id status = %d, want 400", rec.Code)
	}
	if rec := doRequest(router, http.MethodDelete, "/api/v1/users/"+user.ID.String(), "", accessToken); rec.Code != http.StatusNoContent {
		t.Errorf("self delete status = %d, want 204", rec.Code)
	}
}

func TestRefreshTokenCannotBeUsedAsAccessToken(t *testing.T) {
	user := &domain.User{ID: uuid.New(), Name: "Fahim", Email: "fahim@example.com", Role: domain.RoleUser}
	tokens, router := newTestRouter(&stubAuthService{}, &stubUserService{user: user})

	refreshToken, err := tokens.GenerateRefreshToken(user)
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	rec := doRequest(router, http.MethodGet, "/api/v1/users/me", "", refreshToken)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestExpiredAccessTokenIsRejected(t *testing.T) {
	user := &domain.User{ID: uuid.New(), Name: "Fahim", Email: "fahim@example.com", Role: domain.RoleUser}
	_, router := newTestRouter(&stubAuthService{}, &stubUserService{user: user})

	expiredTokens := security.NewTokenManager("0123456789abcdef0123456789abcdef", "test", -time.Minute, time.Hour)
	accessToken, err := expiredTokens.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	rec := doRequest(router, http.MethodGet, "/api/v1/users/me", "", accessToken)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}
