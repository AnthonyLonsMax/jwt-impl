package jwt_test

import (
	"testing"
	"time"

	"codeberg.org/AnthonyLonsMax/jwt"
)

type Human struct {
	Name    string    `json:"name"`
	Age     int       `json:"age"`
	Expired time.Time `json:"expired"`
}

func TestGenerateJWT(t *testing.T) {
	key := []byte("12aad0bc-44d4-4cd4-bcb5-1da47976681c")
	token, err := jwt.GenerateJWT(key, Human{"randomName", 21, time.Now().Add(time.Minute * 30)})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(token)
	jwt.DecodeJWT(key, token)
}
