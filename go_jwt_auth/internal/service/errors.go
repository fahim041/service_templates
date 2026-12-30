package service

import "errors"

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrInvalidToken       = errors.New("invalid or expired token")
	ErrEmailTaken         = errors.New("email is already registered")
	ErrForbidden          = errors.New("forbidden")
	ErrNotFound           = errors.New("resource not found")
)
