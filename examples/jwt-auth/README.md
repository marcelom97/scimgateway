# Custom JWT Authentication Example

Demonstrates implementing JWT authentication by creating a custom authenticator and passing it via config.

## Quick Start

### 1. Generate Keys

```bash
openssl genrsa -out private-key.pem 2048
openssl rsa -in private-key.pem -pubout -out public-key.pem
```

### 2. Run the Server

```bash
go run .
```

### 3. Create a Token

Use any JWT library. Example:

```go
package main

import (
    "fmt"
    "log"
    "os"
    "time"

    "github.com/golang-jwt/jwt/v5"
)

func main() {
    keyData, err := os.ReadFile("private-key.pem")
    if err != nil {
        log.Fatal(err)
    }
    privateKey, err := jwt.ParseRSAPrivateKeyFromPEM(keyData)
    if err != nil {
        log.Fatal(err)
    }

    token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
        "sub": "user123",
        "aud": "scim-gateway",
        "iss": "auth.example.com",
        "exp": time.Now().Add(24 * time.Hour).Unix(),
    })

    tokenString, err := token.SignedString(privateKey)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(tokenString)
}
```

### 4. Test

```bash
TOKEN="your-jwt-token"
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/memory/Users
```

## Building Blocks

**1. Authenticator** (`jwt_authenticator.go` ~100 lines)

```go
type JWTAuthenticator struct {
    publicKey *rsa.PublicKey
    audience  string
    issuer    string
}

func (j *JWTAuthenticator) Authenticate(r *http.Request) error {
    // Extract token, validate signature and claims
}
```

**2. Config** (`main.go`)

```go
jwtAuth, _ := NewJWTAuthenticator("public-key.pem", "aud", "iss")

cfg := &config.Config{
    Plugins: []config.PluginConfig{{
        Name: "memory",
        Auth: &config.AuthConfig{
            Type: "custom",
            Custom: &config.CustomAuth{Authenticator: jwtAuth},
        },
    }},
}
```

**3. Access in plugins**

`JWTAuthenticator` implements `auth.PrincipalAuthenticator`, so the gateway stores the token's subject and claims in the request context that every plugin call receives:

```go
if principal, ok := auth.FromContext(ctx); ok {
    clientID := principal.Subject          // the token's "sub"
    tenant, _ := principal.Claims["tid"].(string)
    // ...
}
```

`ClaimsFromContext(ctx)` returns the same claims as `jwt.MapClaims`.

## Extending

**Multiple algorithms:**
```go
case *jwt.SigningMethodRSA:  return j.rsaKey, nil
case *jwt.SigningMethodECDSA: return j.ecdsaKey, nil
```

**JWKS support:**
```go
kid := extractKID(token)
publicKey := j.fetchFromJWKS(kid)
```

**Token caching:**
```go
if result, ok := j.cache.Get(tokenHash); ok { return result }
```

## License

MIT
