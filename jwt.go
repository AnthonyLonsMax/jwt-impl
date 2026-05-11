package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

type Header struct {
	Algo string `json:"algo"`
	Type string `json:"type"`
}

type JWT struct {
	header Header
}

func GenerateJWT(privateKey []byte, payload any) (string, error) {
	headerBytes, err := json.Marshal(Header{"sha256", "jwt"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	base64Header := base64.URLEncoding.EncodeToString(headerBytes)
	base64Payload := base64.URLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, privateKey)
	_, err = mac.Write([]byte(base64Header))
	if err != nil {
		return "", err
	}
	_, err = mac.Write([]byte("."))
	if err != nil {
		return "", err
	}
	_, err = mac.Write([]byte(base64Payload))
	if err != nil {
		return "", err
	}
	firm := mac.Sum(nil)
	base64Firm := base64.URLEncoding.EncodeToString(firm)
	return strings.Join([]string{base64Header, base64Payload, base64Firm}, "."), nil
}

func DecodeJWT(privateKey []byte, token string) error {
	jwtParts := strings.Split(token, ".")
	if len(jwtParts) != 3 {
		return fmt.Errorf("invalid jwt format expected header.payload.firm")
	}
	_header, _payload, _firm := jwtParts[0], jwtParts[1], jwtParts[2]
	headerBytes, err := base64.URLEncoding.DecodeString(_header)
	if err != nil {
		return err
	}
	payLoadBytes, err := base64.URLEncoding.DecodeString(_payload)
	if err != nil {
		return err
	}
	firmBytes, err := base64.URLEncoding.DecodeString(_firm)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, privateKey)
	_, err = mac.Write([]byte(_header))
	if err != nil {
		return err
	}
	_, err = mac.Write([]byte("."))
	if err != nil {
		return err
	}
	_, err = mac.Write([]byte(_payload))
	if err != nil {
		return err
	}
	expectedMac := mac.Sum(nil)
	if !hmac.Equal(firmBytes, expectedMac) {
		return fmt.Errorf("jwt corrupted or modified")
	}
	var header Header
	err = json.Unmarshal(headerBytes, &header)
	if err != nil {
		return err
	}
	var payload map[string]any
	err = json.Unmarshal(payLoadBytes, &payload)
	if err != nil {
		return err
	}
	fmt.Printf("Header %+v ,Payload %v\n", header, payload)
	return nil
}
