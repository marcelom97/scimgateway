package scimtest

// WithoutFilters leaves out the comparison of about 2,200 filters. A test
// that expects a finding of another check does not need it, and with the race
// detector it takes nearly all of the time.
func WithoutFilters() Option { return func(c *config) { c.noFilters = true } }
