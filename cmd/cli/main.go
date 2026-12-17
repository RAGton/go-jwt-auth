// Comando cli: faz login, guarda o token e consulta a identidade atual.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"example.com/go-jwt-auth/internal/client"
	"example.com/go-jwt-auth/internal/tokenstore"
)

func main() {
	c := client.New(client.NormalizeURL(os.Getenv("AUTH_URL")))

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch strings.ToLower(os.Args[1]) {
	case "login":
		err = login(c)
	case "whoami":
		err = whoami(c)
	case "logout":
		err = tokenstore.Delete()
		if err == nil {
			fmt.Println("Sessão removida.")
		}
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "comando desconhecido: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`Utilização:
  go-jwt-auth login     Faz login e guarda o token localmente
  go-jwt-auth whoami    Mostra o utilizador associado ao token
  go-jwt-auth logout    Remove o token guardado

Variáveis de ambiente:
  AUTH_URL   URL da API (default: http://localhost:8080)`)
}

func login(c *client.Client) error {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Email: ")
	emailLine, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	email := strings.TrimSpace(emailLine)
	if email == "" {
		return errors.New("email não pode ser vazio")
	}

	password, err := readPassword(reader)
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("password não pode ser vazia")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tok, err := c.Login(ctx, email, password)
	if err != nil {
		return err
	}
	if err := tokenstore.Save(tok.Value, tok.ExpiresAt); err != nil {
		return fmt.Errorf("guardar sessão: %w", err)
	}
	fmt.Printf("Login efetuado. Token guardado em %s (válido até %s).\n",
		tokenstore.Path(), tok.ExpiresAt.Local().Format(time.RFC822))
	return nil
}

func readPassword(reader *bufio.Reader) (string, error) {
	fmt.Print("Password: ")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	// stdin não é um terminal (pipe/redirecionamento): usar o mesmo reader
	// do email, senão a linha da password fica no buffer do primeiro reader.
	line, err := reader.ReadString('\n')
	fmt.Println()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func whoami(c *client.Client) error {
	saved, err := tokenstore.Load()
	if err != nil {
		return err
	}
	if !saved.ExpiresAt.IsZero() && time.Now().After(saved.ExpiresAt) {
		fmt.Fprintln(os.Stderr, "aviso: o token local expirou")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := c.Me(ctx, saved.Token)
	if err != nil {
		if strings.Contains(err.Error(), "401") {
			return fmt.Errorf("%w — execute 'login' novamente", err)
		}
		return err
	}
	fmt.Printf("ID: %d\nEmail: %s\n", user.ID, user.Email)
	return nil
}
