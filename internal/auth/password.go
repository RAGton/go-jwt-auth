// Package auth contém hashing de passwords e emissão/verificação de JWTs.
package auth

import (
	"golang.org/x/crypto/bcrypt"
)

// DummyHash é usado quando o utilizador não existe, para que a comparação
// bcrypt demore o mesmo tempo e não revele a existência da conta por timing.
var DummyHash = mustHash("dummy-password-for-timing-only")

func mustHash(password string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return string(h)
}

// HashPassword gera o hash bcrypt de uma password (nunca guarde passwords em claro).
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword compara uma password com o hash bcrypt guardado.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
