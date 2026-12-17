// Package store contém o acesso à base de dados de utilizadores.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq" // driver Postgres para database/sql
)

// ErrNotFound é devolvido quando não existe utilizador com o email indicado.
var ErrNotFound = errors.New("utilizador não encontrado")

// User é a representação persistida de um utilizador.
type User struct {
	ID           int64
	Email        string
	PasswordHash string
}

// Store encapsula a ligação à base de dados.
type Store struct {
	DB *sql.DB
}

// Open abre e verifica a ligação à base de dados.
func Open(dsn string) (*Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("abrir base de dados: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ligar à base de dados: %w", err)
	}
	return &Store{DB: db}, nil
}

// Close fecha a ligação à base de dados.
func (s *Store) Close() error {
	return s.DB.Close()
}

// UserByEmail procura um utilizador pelo email (normalizado em minúsculas).
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, email, password_hash FROM users WHERE email = $1`, email,
	).Scan(&u.ID, &u.Email, &u.PasswordHash)

	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("consultar utilizador: %w", err)
	}
	return u, nil
}

// CreateUser insere um novo utilizador e devolve o ID gerado.
func (s *Store) CreateUser(ctx context.Context, email, passwordHash string) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx,
		`INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id`,
		email, passwordHash,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("criar utilizador: %w", err)
	}
	return id, nil
}
