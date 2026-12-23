module github.com/marcelom97/scimgateway/v2/v1check

go 1.27

require (
	github.com/marcelom97/scimgateway v1.4.1
	github.com/marcelom97/scimgateway/v2 v2.0.0
)

require github.com/google/uuid v1.6.0 // indirect

replace github.com/marcelom97/scimgateway/v2 => ../
