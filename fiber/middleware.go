package fiber

import (
	"github.com/gofiber/fiber/v2"
	ums "github.com/taufiqtab/ums-go-sdk"
)

// AuthMiddleware returns a Fiber handler that validates the Bearer token,
// auto-resolves modules (from cache or API), and stores Claims in c.Locals("ums_user").
func AuthMiddleware(client *ums.Client) fiber.Handler {
	return func(c *fiber.Ctx) error {
		auth := c.Get("Authorization")
		if len(auth) < 8 || auth[:7] != "Bearer " {
			return c.Status(401).JSON(fiber.Map{"message": "unauthorized"})
		}
		claims, err := client.ValidateTokenWithModules(c.UserContext(), auth[7:])
		if err != nil {
			return c.Status(401).JSON(fiber.Map{"message": "invalid token"})
		}
		c.Locals("ums_user", claims)
		return c.Next()
	}
}

// AuthMiddlewareLight returns a Fiber handler that only validates the JWT signature
// without resolving modules. Use for endpoints that don't need permission checks.
func AuthMiddlewareLight(client *ums.Client) fiber.Handler {
	return func(c *fiber.Ctx) error {
		auth := c.Get("Authorization")
		if len(auth) < 8 || auth[:7] != "Bearer " {
			return c.Status(401).JSON(fiber.Map{"message": "unauthorized"})
		}
		claims, err := client.ValidateToken(auth[7:])
		if err != nil {
			return c.Status(401).JSON(fiber.Map{"message": "invalid token"})
		}
		c.Locals("ums_user", claims)
		return c.Next()
	}
}

// RequirePermission returns a Fiber handler that checks the user has a specific permission.
func RequirePermission(module, permission string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		claims, _ := c.Locals("ums_user").(*ums.Claims)
		if claims == nil || !claims.HasPermission(module, permission) {
			return c.Status(403).JSON(fiber.Map{"message": "forbidden"})
		}
		return c.Next()
	}
}

// RequireRole returns a Fiber handler that checks the user has a specific role.
func RequireRole(module, role string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		claims, _ := c.Locals("ums_user").(*ums.Claims)
		if claims == nil || !claims.HasRole(module, role) {
			return c.Status(403).JSON(fiber.Map{"message": "forbidden"})
		}
		return c.Next()
	}
}

// GetUser extracts the UMS Claims from Fiber context.
func GetUser(c *fiber.Ctx) *ums.Claims {
	claims, _ := c.Locals("ums_user").(*ums.Claims)
	return claims
}
