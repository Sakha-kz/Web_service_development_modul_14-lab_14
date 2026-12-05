package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	roleUser  = "user"
	roleAdmin = "admin"
	tokenTTL  = 60 * time.Minute
	issuer    = "secure-tasks"
)

var usernamePattern = regexp.MustCompile("^[A-Za-z0-9_.-]{3,100}$")

type User struct {
	ID           int
	Username     string
	PasswordHash string `json:"-"`
	Role         string
}

type credentials struct {
	Username string
	Password string
}

func validCredentials(c credentials) bool {
	return usernamePattern.MatchString(c.Username) && len(c.Password) >= 8 && len(c.Password) <= 72
}

type principal struct {
	ID   int
	Role string
}

type principalKey struct{}

type claims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func (a app) issueToken(user User, now time.Time) (string, error) {
	value := claims{
		Role: user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: issuer, Subject: strconv.Itoa(user.ID),
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, value).SignedString(a.secret)
}

func (a app) authenticate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Values("Authorization")
		if len(headers) != 1 {
			unauthorized(w)
			return
		}
		parts := strings.Fields(headers[0])
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) > 4096 {
			unauthorized(w)
			return
		}

		var value claims
		token, err := jwt.ParseWithClaims(parts[1], &value, func(_ *jwt.Token) (any, error) {
			return a.secret, nil
		}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(issuer), jwt.WithIssuedAt())
		if err != nil || !token.Valid || value.IssuedAt == nil ||
			!value.ExpiresAt.Time.After(value.IssuedAt.Time) ||
			value.ExpiresAt.Time.Sub(value.IssuedAt.Time) > tokenTTL {
			unauthorized(w)
			return
		}
		id, err := strconv.Atoi(value.Subject)
		if err != nil || id < 1 || id > 2147483647 || (value.Role != roleUser && value.Role != roleAdmin) {
			unauthorized(w)
			return
		}
		ctx := context.WithValue(r.Context(), principalKey{}, principal{ID: id, Role: value.Role})
		next(w, r.WithContext(ctx))
	}
}

func currentUser(r *http.Request) principal {
	user, _ := r.Context().Value(principalKey{}).(principal)
	return user
}

func adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r).Role != roleAdmin {
			forbidden(w)
			return
		}
		next(w, r)
	}
}

func (a app) login(w http.ResponseWriter, r *http.Request) {
	var input credentials
	if !readJSON(w, r, &input) {
		return
	}
	input.Username = strings.TrimSpace(input.Username)
	if !validCredentials(input) {
		unauthorized(w)
		return
	}

	user, err := a.store.findUser(r.Context(), input.Username)
	if err != nil && !errors.Is(err, errNotFound) {
		internal(w, err)
		return
	}
	hash := user.PasswordHash
	if errors.Is(err, errNotFound) {
		hash = a.dummyHash
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(input.Password)) != nil || err != nil {
		unauthorized(w)
		return
	}
	token, err := a.issueToken(user, time.Now())
	if err != nil {
		internal(w, err)
		return
	}
	reply(w, 200, map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": int(tokenTTL / time.Second),
		"user": map[string]any{"id": user.ID, "username": user.Username, "role": user.Role},
	})
}
