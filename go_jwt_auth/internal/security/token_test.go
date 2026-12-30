package security

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"go_jwt_auth/internal/domain"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func testUser() *domain.User {
	return &domain.User{
		ID:    uuid.New(),
		Name:  "Test User",
		Email: "test@example.com",
		Role:  domain.RoleUser,
	}
}

func TestAccessTokenRoundTrip(t *testing.T) {
	manager := NewTokenManager(testSecret, "test", time.Minute, time.Hour)
	user := testUser()

	token, err := manager.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	claims, err := manager.ParseAccessToken(token)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if claims.Subject != user.ID.String() {
		t.Errorf("subject = %q, want %q", claims.Subject, user.ID.String())
	}
	if claims.Type != TypeAccess {
		t.Errorf("type = %q, want %q", claims.Type, TypeAccess)
	}
	if claims.Role != string(user.Role) {
		t.Errorf("role = %q, want %q", claims.Role, user.Role)
	}
	if claims.Issuer != "test" {
		t.Errorf("issuer = %q, want test", claims.Issuer)
	}
	if claims.ExpiresAt == nil || claims.IssuedAt == nil {
		t.Fatal("expected iat and exp claims")
	}
	if ttl := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time); ttl != time.Minute {
		t.Errorf("token TTL = %v, want %v", ttl, time.Minute)
	}
}

func TestRefreshTokenRoundTrip(t *testing.T) {
	manager := NewTokenManager(testSecret, "test", time.Minute, time.Hour)
	user := testUser()

	token, err := manager.GenerateRefreshToken(user)
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}

	claims, err := manager.ParseRefreshToken(token)
	if err != nil {
		t.Fatalf("parse refresh token: %v", err)
	}
	if claims.Subject != user.ID.String() {
		t.Errorf("subject = %q, want %q", claims.Subject, user.ID.String())
	}
	if claims.Type != TypeRefresh {
		t.Errorf("type = %q, want %q", claims.Type, TypeRefresh)
	}
	if claims.ExpiresAt == nil || !claims.ExpiresAt.After(time.Now()) {
		t.Errorf("expiresAt = %v, want in the future", claims.ExpiresAt)
	}
	if _, err := uuid.Parse(claims.ID); err != nil {
		t.Errorf("jti is not a UUID: %q", claims.ID)
	}
}

func TestTokenTypeMismatchIsRejected(t *testing.T) {
	manager := NewTokenManager(testSecret, "test", time.Minute, time.Hour)
	user := testUser()

	access, err := manager.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	if _, err := manager.ParseRefreshToken(access); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("refresh parse of access token err = %v, want %v", err, ErrTokenInvalid)
	}

	refresh, err := manager.GenerateRefreshToken(user)
	if err != nil {
		t.Fatalf("generate refresh token: %v", err)
	}
	if _, err := manager.ParseAccessToken(refresh); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("access parse of refresh token err = %v, want %v", err, ErrTokenInvalid)
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	manager := NewTokenManager(testSecret, "test", -time.Minute, -time.Minute)
	user := testUser()

	token, err := manager.GenerateAccessToken(user)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	if _, err := manager.ParseAccessToken(token); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("err = %v, want %v", err, ErrTokenExpired)
	}
}

func TestTokenSignedWithDifferentSecretIsRejected(t *testing.T) {
	signer := NewTokenManager(testSecret, "test", time.Minute, time.Hour)
	verifier := NewTokenManager(strings.Repeat("f", 32), "test", time.Minute, time.Hour)

	token, err := signer.GenerateAccessToken(testUser())
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	if _, err := verifier.ParseAccessToken(token); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("err = %v, want %v", err, ErrTokenInvalid)
	}
}

func TestTokenFromDifferentIssuerIsRejected(t *testing.T) {
	signer := NewTokenManager(testSecret, "issuer-a", time.Minute, time.Hour)
	verifier := NewTokenManager(testSecret, "issuer-b", time.Minute, time.Hour)

	token, err := signer.GenerateAccessToken(testUser())
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	if _, err := verifier.ParseAccessToken(token); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("err = %v, want %v", err, ErrTokenInvalid)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	manager := NewTokenManager(testSecret, "test", time.Minute, time.Hour)
	if _, err := manager.ParseAccessToken("not-a-token"); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("err = %v, want %v", err, ErrTokenInvalid)
	}
}
