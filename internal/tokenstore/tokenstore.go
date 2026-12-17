// Package tokenstore guarda o token da CLI no diretório de configuração do utilizador.
package tokenstore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const appDir = "go-jwt-auth"

// Saved é o conteúdo do ficheiro de token.
type Saved struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func tokenPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, appDir, "token.json"), nil
}

// Save grava o token com permissões 0600 (só o utilizador o consegue ler).
func Save(token string, expiresAt time.Time) error {
	path, err := tokenPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(Saved{Token: token, ExpiresAt: expiresAt})
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// Load lê o token guardado.
func Load() (Saved, error) {
	path, err := tokenPath()
	if err != nil {
		return Saved{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Saved{}, errors.New("sessão não encontrada: execute primeiro 'go-jwt-auth login'")
	}
	if err != nil {
		return Saved{}, err
	}
	var saved Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		return Saved{}, err
	}
	if saved.Token == "" {
		return Saved{}, errors.New("ficheiro de sessão inválido")
	}
	return saved, nil
}

// Delete remove o token guardado (logout).
func Delete() error {
	path, err := tokenPath()
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Path devolve o caminho do ficheiro de sessão (para mensagens ao utilizador).
func Path() string {
	path, err := tokenPath()
	if err != nil {
		return "(indisponível)"
	}
	return path
}
