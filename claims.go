// Package ums provides a Go SDK for integrating with UMS (User Management System).
package ums

import "github.com/golang-jwt/jwt/v5"

// ModuleClaim represents a module assignment in the JWT.
type ModuleClaim struct {
	Module       string   `json:"module"`
	ParentModule *string  `json:"parent_module"`
	Roles        []string `json:"roles"`
	Permissions  []string `json:"permissions"`
}

// Claims is the UMS JWT payload structure.
type Claims struct {
	UserID  string        `json:"user_id"`
	Email   string        `json:"email"`
	AppID   string        `json:"app_id"`
	Modules []ModuleClaim `json:"modules"`
	jwt.RegisteredClaims
}

// HasPermission checks if the user has a specific permission in a module.
func (c *Claims) HasPermission(module, permission string) bool {
	for _, m := range c.Modules {
		if m.Module == module {
			for _, p := range m.Permissions {
				if p == permission {
					return true
				}
			}
		}
	}
	return false
}

// HasRole checks if the user has a specific role in a module.
func (c *Claims) HasRole(module, role string) bool {
	for _, m := range c.Modules {
		if m.Module == module {
			for _, r := range m.Roles {
				if r == role {
					return true
				}
			}
		}
	}
	return false
}

// HasModule checks if the user has access to a module.
func (c *Claims) HasModule(module string) bool {
	for _, m := range c.Modules {
		if m.Module == module {
			return true
		}
	}
	return false
}

// TokenPair holds the access token and refresh token.
type TokenPair struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
}
