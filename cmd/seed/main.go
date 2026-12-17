// Comando seed: cria um utilizador com password hasheada na base de dados.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"example.com/go-jwt-auth/internal/auth"
	"example.com/go-jwt-auth/internal/store"
)

func main() {
	email := flag.String("email", "", "email do utilizador a criar")
	password := flag.String("password", "", "password (também pode usar SEED_PASSWORD)")
	flag.Parse()

	if envPassword := os.Getenv("SEED_PASSWORD"); envPassword != "" && *password == "" {
		*password = envPassword
	}

	normalized := strings.ToLower(strings.TrimSpace(*email))
	if !strings.Contains(normalized, "@") || len(*password) < 8 {
		fmt.Fprintln(os.Stderr, "use: seed -email utilizador@example.com -password 'minimo-8-caracteres'")
		os.Exit(2)
	}

	hash, err := auth.HashPassword(*password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro ao gerar hash:", err)
		os.Exit(1)
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "postgres://postgres:postgres@localhost:5432/authdb?sslmode=disable"
	}
	st, err := store.Open(dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro ao ligar à base de dados:", err)
		os.Exit(1)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	id, err := st.CreateUser(ctx, normalized, hash)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro ao criar utilizador:", err)
		os.Exit(1)
	}
	fmt.Printf("utilizador criado: id=%d email=%s\n", id, normalized)
}
