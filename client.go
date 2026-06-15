package ums

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// Client is the UMS SDK client for Go services.
type Client struct {
	baseURL string
	jwks    keyfunc.Keyfunc
	http    *http.Client
}

// NewClient creates a new UMS client. It fetches the JWKS from the UMS server.
func NewClient(baseURL string) (*Client, error) {
	jwksURL := baseURL + "/.well-known/jwks.json"
	jwks, err := keyfunc.NewDefault([]string{jwksURL})
	if err != nil {
		return nil, fmt.Errorf("ums: fetch JWKS: %w", err)
	}
	return &Client{baseURL: baseURL, jwks: jwks, http: &http.Client{}}, nil
}

// ValidateToken verifies a JWT using the JWKS public key and returns the claims.
func (c *Client) ValidateToken(tokenString string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, c.jwks.KeyfuncCtx(context.Background()),
		jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		return nil, fmt.Errorf("ums: invalid token: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("ums: token not valid")
	}
	return claims, nil
}

// RefreshToken exchanges a refresh token for a new token pair.
func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*TokenPair, error) {
	body, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/auth/refresh", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ums: refresh request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ums: refresh failed with status %d", resp.StatusCode)
	}

	var result struct {
		Data TokenPair `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ums: decode refresh response: %w", err)
	}
	return &result.Data, nil
}

// ValidateTokenRemote calls UMS /auth/validate endpoint for server-side validation.
func (c *Client) ValidateTokenRemote(ctx context.Context, token string) (*Claims, error) {
	body, _ := json.Marshal(map[string]string{"token": token})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/auth/validate", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ums: validate request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ums: validate failed with status %d", resp.StatusCode)
	}

	var result struct {
		Data Claims `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ums: decode validate response: %w", err)
	}
	return &result.Data, nil
}
