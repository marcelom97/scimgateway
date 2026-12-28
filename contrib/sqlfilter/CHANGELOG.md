# Changelog

## [Unreleased]

## [v0.1.0-beta.1] - 2026-12-28

The first version: SCIM filters and `sortBy` as SQL for PostgreSQL and SQLite, for stores with columns and for stores with one JSON document per resource. What SQL cannot answer exactly is returned, for `inmem.List`. It needs v2.0.0-beta.1 of the gateway:

```bash
go get github.com/marcelom97/scimgateway/contrib/sqlfilter@v0.1.0-beta.1
```
