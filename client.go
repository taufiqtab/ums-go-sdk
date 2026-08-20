package ums

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// DefaultModulesCacheTTL is the default time modules are cached before re-fetching.
const DefaultModulesCacheTTL = 5 * time.Minute

// ClientOption is a functional option for Client configuration.
type ClientOption func(*Client)

// WithModulesCacheTTL sets the TTL for the modules cache.
// Default is 5 minutes.
func WithModulesCacheTTL(ttl time.Duration) ClientOption {
	return func(c *Client) {
		c.cache = newModulesCache(ttl)
	}
}

// WithHTTPClient sets a custom HTTP client.
func WithHTTPClient(httpClient *http.Client) ClientOption {
	return func(c *Client) {
		c.http = httpClient
	}
}

// Client is the UMS SDK client for Go services.
type Client struct {
	baseURL string
	jwks    keyfunc.Keyfunc
	http    *http.Client
	cache   *modulesCache
}

// NewClient creates a new UMS client. It fetches the JWKS from the UMS server.
func NewClient(baseURL string, opts ...ClientOption) (*Client, error) {
	jwksURL := baseURL + "/.well-known/jwks.json"
	jwks, err := keyfunc.NewDefault([]string{jwksURL})
	if err != nil {
		return nil, fmt.Errorf("ums: fetch JWKS: %w", err)
	}

	c := &Client{
		baseURL: baseURL,
		jwks:    jwks,
		http:    &http.Client{Timeout: 10 * time.Second},
		cache:   newModulesCache(DefaultModulesCacheTTL),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c, nil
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

// ValidateTokenWithModules validates a JWT and resolves modules (from cache or API).
// This is the recommended method for lean token apps — it auto-fetches and caches
// modules so that subsequent requests with the same token don't hit the API.
func (c *Client) ValidateTokenWithModules(ctx context.Context, tokenString string) (*Claims, error) {
	claims, err := c.ValidateToken(tokenString)
	if err != nil {
		return nil, err
	}

	// If modules are already in token (full JWT), return as-is
	if len(claims.Modules) > 0 {
		return claims, nil
	}

	// Cache key: use JTI (unique per token) so cache invalidates on refresh
	cacheKey := claims.ID // JWT "jti" field
	if cacheKey == "" {
		// Fallback to user_id + app_id if no JTI
		cacheKey = claims.UserID + ":" + claims.AppID
	}

	// Try cache first
	if modules, ok := c.cache.get(cacheKey); ok {
		claims.Modules = modules
		return claims, nil
	}

	// Cache miss — fetch from API
	modules, err := c.FetchModules(ctx, tokenString)
	if err != nil {
		return nil, fmt.Errorf("ums: auto-fetch modules: %w", err)
	}

	// Store in cache
	c.cache.set(cacheKey, modules)
	claims.Modules = modules

	return claims, nil
}

// InvalidateModulesCache removes cached modules for a specific token JTI.
// Useful when you know permissions have changed (e.g., after role update).
func (c *Client) InvalidateModulesCache(jti string) {
	c.cache.invalidate(jti)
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

// FetchModules retrieves the user's modules from UMS API.
func (c *Client) FetchModules(ctx context.Context, token string) ([]ModuleClaim, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/me/modules", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ums: fetch modules: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ums: fetch modules failed with status %d", resp.StatusCode)
	}

	var result struct {
		Data []ModuleClaim `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ums: decode modules response: %w", err)
	}
	return result.Data, nil
}
