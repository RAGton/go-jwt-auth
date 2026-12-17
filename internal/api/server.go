// Package api expõe os endpoints HTTP da autenticação.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"example.com/go-jwt-auth/internal/auth"
	"example.com/go-jwt-auth/internal/config"
	"example.com/go-jwt-auth/internal/store"
)

// Server é o servidor da API.
type Server struct {
	cfg    config.Config
	store  *store.Store
	tokens *auth.TokenManager
	log    *slog.Logger
}

// New cria um servidor com as dependências necessárias.
func New(cfg config.Config, s *store.Store, log *slog.Logger) *Server {
	return &Server{
		cfg:    cfg,
		store:  s,
		tokens: auth.NewTokenManager(cfg.JWTSecret, cfg.JWTTTL),
		log:    log,
	}
}

// Handler devolve o router com todas as rotas.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /login", s.login)
	mux.Handle("GET /me", s.requireAuth(http.HandlerFunc(s.me)))
	return mux
}

// Run arranca o servidor e desliga-o gracefulmente quando ctx é cancelado.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.log.Info("servidor a ouvir", "addr", s.cfg.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.log.Info("a desligar servidor")
		return srv.Shutdown(shutdownCtx)
	}
}

// NotifyContext devolve um contexto cancelado por SIGINT ou SIGTERM.
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	ExpiresIn int64     `json:"expires_in"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "JSON inválido")
		return
	}

	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "email e password são obrigatórios")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	user, err := s.store.UserByEmail(ctx, req.Email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("falha ao consultar utilizador", "err", err)
		writeError(w, http.StatusInternalServerError, "erro interno")
		return
	}

	// Mesmo quando o utilizador não existe, fazemos um bcrypt para evitar
	// timing differences que revelem quais os emails registados.
	hash := auth.DummyHash
	if err == nil {
		hash = user.PasswordHash
	}
	if !auth.CheckPassword(hash, req.Password) {
		writeError(w, http.StatusUnauthorized, "credenciais inválidas")
		return
	}

	raw, expiresAt, err := s.tokens.Issue(user.ID, user.Email)
	if err != nil {
		s.log.Error("falha ao emitir token", "err", err)
		writeError(w, http.StatusInternalServerError, "erro interno")
		return
	}

	writeJSON(w, http.StatusOK, loginResponse{
		Token:     raw,
		TokenType: "Bearer",
		ExpiresIn: int64(s.tokens.TTL().Seconds()),
		ExpiresAt: expiresAt,
	})
}

type claimsKey struct{}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "token em falta")
			return
		}
		claims, err := s.tokens.Verify(parts[1])
		if err != nil {
			writeError(w, http.StatusUnauthorized, "token inválido ou expirado")
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey{}, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	claims, ok := r.Context().Value(claimsKey{}).(*auth.Claims)
	if !ok {
		writeError(w, http.StatusUnauthorized, "token inválido")
		return
	}
	id, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "token inválido")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":    id,
		"email": claims.Email,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// A resposta já foi iniciada; não há nada útil a fazer se a escrita falhar.
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
