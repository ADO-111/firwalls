package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"separ/internal/store"
)

const (
	sessionCookie = "separ_session"
	sessionTTL    = 7 * 24 * time.Hour
	bcryptCost    = 12
)

// dummyHash is compared against when the email is unknown, so a login for a
// missing account takes as long as one with a wrong password.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("separ-timing-equaliser"), bcryptCost)

type ctxUserKey struct{}

func userFrom(ctx context.Context) store.User {
	u, _ := ctx.Value(ctxUserKey{}).(store.User)
	return u
}

func hashToken(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

func (c *credentials) normalize() {
	c.Email = strings.ToLower(strings.TrimSpace(c.Email))
	c.Name = strings.TrimSpace(c.Name)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	in.normalize()
	if _, err := mail.ParseAddress(in.Email); err != nil || len(in.Email) > 254 {
		writeError(w, http.StatusBadRequest, "invalid_email", "ایمیل معتبر نیست.")
		return
	}
	if n := utf8.RuneCountInString(in.Password); n < 10 || len(in.Password) > 72 {
		// bcrypt only uses the first 72 bytes.
		writeError(w, http.StatusBadRequest, "weak_password", "رمز عبور باید بین ۱۰ تا ۷۲ کاراکتر باشد.")
		return
	}
	if utf8.RuneCountInString(in.Name) > 100 {
		writeError(w, http.StatusBadRequest, "invalid_name", "نام حداکثر ۱۰۰ کاراکتر است.")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcryptCost)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	u, err := s.store.CreateUser(r.Context(), in.Email, in.Name, string(hash))
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "email_taken", "با این ایمیل قبلاً حساب ساخته شده است.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.startSession(w, r, u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	in.normalize()
	u, err := s.store.UserByEmail(r.Context(), in.Email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, err)
		return
	}
	hash := dummyHash
	if err == nil {
		hash = []byte(u.PasswordHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(in.Password)) != nil || err != nil {
		writeError(w, http.StatusUnauthorized, "bad_credentials", "ایمیل یا رمز عبور درست نیست.")
		return
	}
	if err := s.startSession(w, r, u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.store.DeleteSession(r.Context(), hashToken(c.Value)); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.SetCookie(w, s.cookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, userFrom(r.Context()))
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	if err := s.store.CreateSession(r.Context(), hashToken(tok), userID, time.Now().Add(sessionTTL)); err != nil {
		return err
	}
	http.SetCookie(w, s.cookie(tok, int(sessionTTL.Seconds())))
	return nil
}

func (s *Server) cookie(val string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: sessionCookie, Value: val, Path: "/api", MaxAge: maxAge,
		HttpOnly: true, Secure: s.cfg.SecureCookies, SameSite: http.SameSiteStrictMode,
	}
}

// requireAuth loads the session user or answers 401.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "لطفاً دوباره وارد شوید.")
			return
		}
		u, err := s.store.UserBySession(r.Context(), hashToken(c.Value))
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "لطفاً دوباره وارد شوید.")
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxUserKey{}, u)))
	}
}
