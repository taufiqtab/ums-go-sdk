# ums-go-sdk

Go SDK for integrating with UMS (User Management System).

## Install

```bash
go get github.com/taufiqtab/ums-go-sdk
```

## Usage

### net/http

```go
package main

import (
	"net/http"

	ums "github.com/taufiqtab/ums-go-sdk"
)

func main() {
	client, _ := ums.NewClient("https://ums.yourserver.com")

	mux := http.NewServeMux()
	mux.Handle("/api/reports", ums.RequirePermission("reports", "read")(http.HandlerFunc(reportsHandler)))

	protected := client.AuthMiddleware(mux)
	http.ListenAndServe(":8000", protected)
}

func reportsHandler(w http.ResponseWriter, r *http.Request) {
	user := ums.GetUser(r.Context())
	w.Write([]byte("Hello " + user.Email))
}
```

### Fiber

```go
import (
	ums "github.com/taufiqtab/ums-go-sdk"
	umsFiber "github.com/taufiqtab/ums-go-sdk/fiber"
)

func main() {
	client, _ := ums.NewClient("https://ums.yourserver.com")
	app := fiber.New()

	api := app.Group("/api", umsFiber.AuthMiddleware(client))
	api.Get("/reports", umsFiber.RequirePermission("reports", "read"), getReports)

	app.Listen(":8000")
}

func getReports(c *fiber.Ctx) error {
	user := umsFiber.GetUser(c)
	return c.JSON(fiber.Map{"email": user.Email})
}
```

### Gin

```go
import (
	ums "github.com/taufiqtab/ums-go-sdk"
	umsGin "github.com/taufiqtab/ums-go-sdk/gin"
)

func main() {
	client, _ := ums.NewClient("https://ums.yourserver.com")
	r := gin.Default()

	api := r.Group("/api", umsGin.AuthMiddleware(client))
	api.GET("/reports", umsGin.RequirePermission("reports", "read"), getReports)

	r.Run(":8000")
}

func getReports(c *gin.Context) {
	user := umsGin.GetUser(c)
	c.JSON(200, gin.H{"email": user.Email})
}
```

## API

### Client

| Method | Description |
|--------|-------------|
| `NewClient(baseURL)` | Create client (fetches JWKS) |
| `ValidateToken(token)` | Verify JWT locally using JWKS |
| `RefreshToken(ctx, refreshToken)` | Exchange refresh token for new pair |
| `ValidateTokenRemote(ctx, token)` | Validate via UMS `/auth/validate` endpoint |

### Claims

| Method | Description |
|--------|-------------|
| `HasPermission(module, perm)` | Check permission in module |
| `HasRole(module, role)` | Check role in module |
| `HasModule(module)` | Check module access |

### Middleware

| Function | Description |
|----------|-------------|
| `AuthMiddleware` | Validate token, inject claims into context |
| `RequirePermission(module, perm)` | Check permission after auth |
| `RequireRole(module, role)` | Check role after auth |
| `GetUser(ctx)` | Extract claims from context |
