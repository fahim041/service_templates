package handler

import (
	"log/slog"
	"net/http"

	"go_jwt_auth/internal/security"
)

type RouterDeps struct {
	Auth   *AuthHandler
	Users  *UserHandler
	Health *HealthHandler
	Tokens *security.TokenManager
	Logger *slog.Logger
}

func NewRouter(deps RouterDeps) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /livez", deps.Health.Live)
	mux.HandleFunc("GET /readyz", deps.Health.Ready)

	mux.HandleFunc("POST /api/v1/auth/register", deps.Auth.Register)
	mux.HandleFunc("POST /api/v1/auth/login", deps.Auth.Login)
	mux.HandleFunc("POST /api/v1/auth/refresh", deps.Auth.Refresh)

	mux.Handle("GET /api/v1/users/me", Auth(http.HandlerFunc(deps.Users.Me), deps.Tokens))
	mux.Handle("GET /api/v1/users/{id}", Auth(http.HandlerFunc(deps.Users.Get), deps.Tokens))
	mux.Handle("DELETE /api/v1/users/{id}", Auth(http.HandlerFunc(deps.Users.Delete), deps.Tokens))

	var router http.Handler = mux
	router = Recovery(deps.Logger)(router)
	router = Logging(deps.Logger)(router)
	router = RequestID(router)
	return router
}
