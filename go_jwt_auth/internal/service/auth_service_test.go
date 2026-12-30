package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"go_jwt_auth/internal/domain"
	"go_jwt_auth/internal/security"
)

type fakeUserRepo struct {
	byID    map[uuid.UUID]*domain.User
	byEmail map[string]uuid.UUID
}

func newFakeUserRepo() *fakeUserRepo {
	return &fakeUserRepo{byID: map[uuid.UUID]*domain.User{}, byEmail: map[string]uuid.UUID{}}
}

func (r *fakeUserRepo) Create(_ context.Context, user *domain.User) error {
	if _, ok := r.byEmail[user.Email]; ok {
		return domain.ErrEmailExists
	}
	user.ID = uuid.New()
	now := time.Now()
	user.CreatedAt, user.UpdatedAt = now, now
	copied := *user
	r.byID[user.ID] = &copied
	r.byEmail[user.Email] = user.ID
	return nil
}

func (r *fakeUserRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.User, error) {
	user, ok := r.byID[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	copied := *user
	return &copied, nil
}

func (r *fakeUserRepo) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	id, ok := r.byEmail[email]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return r.GetByID(ctx, id)
}

func (r *fakeUserRepo) Delete(_ context.Context, id uuid.UUID) error {
	user, ok := r.byID[id]
	if !ok {
		return domain.ErrNotFound
	}
	delete(r.byEmail, user.Email)
	delete(r.byID, id)
	return nil
}

func newTestAuthService() (*AuthService, *fakeUserRepo) {
	users := newFakeUserRepo()
	tokens := security.NewTokenManager("0123456789abcdef0123456789abcdef", "test", time.Minute, time.Hour)
	svc := NewAuthService(users, tokens, security.NewPasswordHasher(4))
	return svc, users
}

func TestAuthServiceRegisterAndLogin(t *testing.T) {
	svc, _ := newTestAuthService()
	ctx := context.Background()

	result, err := svc.Register(ctx, RegisterInput{
		Name:     "Fahim",
		Email:    "Fahim@Example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if result.User.Email != "fahim@example.com" {
		t.Errorf("email = %q, want normalized lowercase", result.User.Email)
	}
	if result.User.Role != domain.RoleUser {
		t.Errorf("role = %q, want %q", result.User.Role, domain.RoleUser)
	}
	if result.Tokens.AccessToken == "" || result.Tokens.RefreshToken == "" {
		t.Error("expected non-empty token pair")
	}

	if _, err := svc.Register(ctx, RegisterInput{
		Name:     "Fahim",
		Email:    "fahim@example.com",
		Password: "password123",
	}); !errors.Is(err, ErrEmailTaken) {
		t.Errorf("duplicate register err = %v, want %v", err, ErrEmailTaken)
	}

	login, err := svc.Login(ctx, "FAHIM@example.com", "password123")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if login.User.ID != result.User.ID {
		t.Errorf("login user id = %v, want %v", login.User.ID, result.User.ID)
	}

	if _, err := svc.Login(ctx, "fahim@example.com", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password err = %v, want %v", err, ErrInvalidCredentials)
	}
	if _, err := svc.Login(ctx, "nobody@example.com", "password123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown email err = %v, want %v", err, ErrInvalidCredentials)
	}
}

func TestAuthServiceRefreshIssuesNewTokens(t *testing.T) {
	svc, _ := newTestAuthService()
	ctx := context.Background()

	result, err := svc.Register(ctx, RegisterInput{Name: "Fahim", Email: "fahim@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	refreshed, err := svc.Refresh(ctx, result.Tokens.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if refreshed.Tokens.RefreshToken == result.Tokens.RefreshToken {
		t.Error("expected a new refresh token")
	}
	if refreshed.Tokens.AccessToken == "" {
		t.Error("expected a new access token")
	}
	if refreshed.User.ID != result.User.ID {
		t.Errorf("refresh user id = %v, want %v", refreshed.User.ID, result.User.ID)
	}
}

func TestAuthServiceRefreshUnknownUser(t *testing.T) {
	svc, users := newTestAuthService()
	ctx := context.Background()

	result, err := svc.Register(ctx, RegisterInput{Name: "Fahim", Email: "fahim@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := users.Delete(ctx, result.User.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if _, err := svc.Refresh(ctx, result.Tokens.RefreshToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("refresh for deleted user err = %v, want %v", err, ErrInvalidToken)
	}
}

func TestAuthServiceRefreshRejectsAccessAndGarbage(t *testing.T) {
	svc, _ := newTestAuthService()
	ctx := context.Background()

	result, err := svc.Register(ctx, RegisterInput{Name: "Fahim", Email: "fahim@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := svc.Refresh(ctx, result.Tokens.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("access token as refresh err = %v, want %v", err, ErrInvalidToken)
	}
	if _, err := svc.Refresh(ctx, "garbage"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("garbage refresh err = %v, want %v", err, ErrInvalidToken)
	}
}

func TestUserServiceDeleteAuthorization(t *testing.T) {
	repo := newFakeUserRepo()
	svc := NewUserService(repo)
	ctx := context.Background()

	actor := &domain.User{Name: "Actor", Email: "actor@example.com", PasswordHash: "hash", Role: domain.RoleUser}
	target := &domain.User{Name: "Target", Email: "target@example.com", PasswordHash: "hash", Role: domain.RoleUser}
	if err := repo.Create(ctx, actor); err != nil {
		t.Fatalf("create actor: %v", err)
	}
	if err := repo.Create(ctx, target); err != nil {
		t.Fatalf("create target: %v", err)
	}

	if err := svc.Delete(ctx, target.ID, actor.ID, domain.RoleUser); !errors.Is(err, ErrForbidden) {
		t.Errorf("non-admin deleting other user err = %v, want %v", err, ErrForbidden)
	}
	if err := svc.Delete(ctx, target.ID, uuid.New(), domain.RoleAdmin); err != nil {
		t.Errorf("admin delete err = %v, want nil", err)
	}
	if _, err := svc.GetByID(ctx, target.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("get deleted user err = %v, want %v", err, ErrNotFound)
	}
	if err := svc.Delete(ctx, uuid.New(), actor.ID, domain.RoleAdmin); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing user err = %v, want %v", err, ErrNotFound)
	}
}
