// Package config carrega a configuração da API a partir de variáveis de ambiente.
package config

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// Config contém a configuração necessária para arrancar o servidor.
type Config struct {
	Addr        string
	DatabaseURL string
	JWTSecret   []byte
	JWTTTL      time.Duration
}

// Load lê a configuração do ambiente. Falha se o segredo do JWT for fraco ou ausente.
func Load() (Config, error) {
	secret := os.Getenv("JWT_SECRET")
	if len(secret) < 32 {
		return Config{}, errors.New("JWT_SECRET é obrigatório e deve ter pelo menos 32 caracteres")
	}

	ttl := 15 * time.Minute
	if v := os.Getenv("JWT_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("JWT_TTL inválido: %q", v)
		}
		ttl = d
	}

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://postgres:postgres@localhost:5432/authdb?sslmode=disable"
	}

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}

	return Config{
		Addr:        addr,
		DatabaseURL: dbURL,
		JWTSecret:   []byte(secret),
		JWTTTL:      ttl,
	}, nil
}
