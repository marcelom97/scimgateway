module github.com/marcelom97/scimgateway/examples/jwt-auth

go 1.27

require (
	github.com/golang-jwt/jwt/v5 v5.3.0
	github.com/marcelom97/scimgateway/v2 v2.0.0-00010101000000-000000000000
)

replace github.com/marcelom97/scimgateway/v2 => ../..
