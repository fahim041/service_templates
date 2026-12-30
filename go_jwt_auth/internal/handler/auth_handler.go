package handler

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"go_jwt_auth/internal/domain"
	"go_jwt_auth/internal/service"
	"go_jwt_auth/internal/validation"
)

type AuthService interface {
	Register(ctx context.Context, input service.RegisterInput) (*service.AuthResult, error)
	Login(ctx context.Context, email, password string) (*service.AuthResult, error)
	Refresh(ctx context.Context, refreshToken string) (*service.AuthResult, error)
}

type AuthHandler struct {
	auth      AuthService
	validator *validation.Validator
	maxBody   int64
	logger    *slog.Logger
}

func NewAuthHandler(auth AuthService, validator *validation.Validator, maxBody int64, logger *slog.Logger) *AuthHandler {
	return &AuthHandler{auth: auth, validator: validator, maxBody: maxBody, logger: logger}
}

type registerRequest struct {
	Name     string `json:"name" validate:"required,min=2,max=100"`
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required,min=8,maxbytes=72"`
}

type loginRequest struct {
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

type authResponse struct {
	User   *domain.User  `json:"user"`
	Tokens tokenResponse `json:"tokens"`
}

func newAuthResponse(result *service.AuthResult) authResponse {
	return authResponse{
		User: result.User,
		Tokens: tokenResponse{
			AccessToken:  result.Tokens.AccessToken,
			RefreshToken: result.Tokens.RefreshToken,
			TokenType:    "Bearer",
			ExpiresIn:    result.Tokens.ExpiresIn,
		},
	}
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(w, r, &req, h.maxBody); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if err := h.validator.Struct(&req); err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	result, err := h.auth.Register(r.Context(), service.RegisterInput{
		Name:     req.Name,
		Email:    req.Email,
		Password: req.Password,
	})
	if err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	writeJSON(w, http.StatusCreated, newAuthResponse(result))
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, &req, h.maxBody); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if err := h.validator.Struct(&req); err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	result, err := h.auth.Login(r.Context(), req.Email, req.Password)
	if err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	writeJSON(w, http.StatusOK, newAuthResponse(result))
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(w, r, &req, h.maxBody); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := h.validator.Struct(&req); err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	result, err := h.auth.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		writeServiceError(w, err, h.logger)
		return
	}
	writeJSON(w, http.StatusOK, newAuthResponse(result))
}
