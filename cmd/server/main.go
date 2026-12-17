// Comando server: arranca a API de autenticação.
package main

import (
	"context"
	"log/slog"
	"os"

	"example.com/go-jwt-auth/internal/api"
	"example.com/go-jwt-auth/internal/config"
	"example.com/go-jwt-auth/internal/store"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		log.Error("configuração inválida", "err", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.DatabaseURL)
	if err != nil {
		log.Error("base de dados indisponível", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	ctx, stop := api.NotifyContext(context.Background())
	defer stop()

	if err := api.New(cfg, st, log).Run(ctx); err != nil {
		log.Error("servidor terminou com erro", "err", err)
		os.Exit(1)
	}
}
