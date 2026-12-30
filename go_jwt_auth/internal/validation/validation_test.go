package validation

import (
	"strings"
	"testing"
)

type testInput struct {
	Name     string `json:"name" validate:"required,min=2,max=100"`
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required,min=8,maxbytes=72"`
}

func TestValidatorValid(t *testing.T) {
	err := New().Struct(&testInput{
		Name:     "Fahim",
		Email:    "fahim@example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("expected valid input, got %v", err)
	}
}

func TestValidatorCollectsFieldErrors(t *testing.T) {
	err := New().Struct(&testInput{Name: "A", Email: "not-an-email", Password: "short"})
	errs, ok := err.(Errors)
	if !ok {
		t.Fatalf("err type = %T, want validation.Errors", err)
	}
	if len(errs) != 3 {
		t.Fatalf("len(errs) = %d, want 3", len(errs))
	}
	fields := map[string]bool{}
	for _, fe := range errs {
		fields[fe.Field] = true
		if fe.Message == "" {
			t.Errorf("empty message for field %q", fe.Field)
		}
	}
	for _, want := range []string{"name", "email", "password"} {
		if !fields[want] {
			t.Errorf("missing error for field %q", want)
		}
	}
}

func TestValidatorMaxBytes(t *testing.T) {
	err := New().Struct(&testInput{
		Name:     "Fahim",
		Email:    "fahim@example.com",
		Password: strings.Repeat("a", 73),
	})
	errs, ok := err.(Errors)
	if !ok {
		t.Fatalf("err type = %T, want validation.Errors", err)
	}
	if len(errs) != 1 || errs[0].Field != "password" {
		t.Fatalf("errs = %+v, want a single password error", errs)
	}
}
