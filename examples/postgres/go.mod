module github.com/marcelom97/scimgateway/examples/postgres

go 1.27

require (
	github.com/lib/pq v1.10.9
	github.com/marcelom97/scimgateway/contrib/sqlfilter v0.0.0-00010101000000-000000000000
	github.com/marcelom97/scimgateway/v2 v2.0.0-00010101000000-000000000000
)

replace (
	github.com/marcelom97/scimgateway/contrib/sqlfilter => ../../contrib/sqlfilter
	github.com/marcelom97/scimgateway/v2 => ../..
)
