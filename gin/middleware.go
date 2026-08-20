package gin

import (
	"net/http"

	"github.com/gin-gonic/gin"
	ums "github.com/taufiqtab/ums-go-sdk"
)

// AuthMiddleware returns a Gin handler that validates the Bearer token,
// auto-resolves modules (from cache or API), and stores Claims in c.Get("ums_user").
func AuthMiddleware(client *ums.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		if len(auth) < 8 || auth[:7] != "Bearer " {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "unauthorized"})
			return
		}
		claims, err := client.ValidateTokenWithModules(c.Request.Context(), auth[7:])
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "invalid token"})
			return
		}
		c.Set("ums_user", claims)
		c.Next()
	}
}

// AuthMiddlewareLight returns a Gin handler that only validates the JWT signature
// without resolving modules. Use for endpoints that don't need permission checks.
func AuthMiddlewareLight(client *ums.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		if len(auth) < 8 || auth[:7] != "Bearer " {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "unauthorized"})
			return
		}
		claims, err := client.ValidateToken(auth[7:])
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"message": "invalid token"})
			return
		}
		c.Set("ums_user", claims)
		c.Next()
	}
}

// RequirePermission returns a Gin handler that checks the user has a specific permission.
func RequirePermission(module, permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims := GetUser(c)
		if claims == nil || !claims.HasPermission(module, permission) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"message": "forbidden"})
			return
		}
		c.Next()
	}
}

// RequireRole returns a Gin handler that checks the user has a specific role.
func RequireRole(module, role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims := GetUser(c)
		if claims == nil || !claims.HasRole(module, role) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"message": "forbidden"})
			return
		}
		c.Next()
	}
}

// GetUser extracts the UMS Claims from Gin context.
func GetUser(c *gin.Context) *ums.Claims {
	val, exists := c.Get("ums_user")
	if !exists {
		return nil
	}
	claims, _ := val.(*ums.Claims)
	return claims
}
