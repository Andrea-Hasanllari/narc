package db

import (
	"context"
	"fmt"
)

// stubCollector stands in for engines whose collectors aren't built yet so the
// CLI surface and factory compile and report a clean "not implemented" instead
// of an obscure failure.
type stubCollector struct{ engine Engine }

func openStub(e Engine) Collector { return &stubCollector{engine: e} }

func (s *stubCollector) Collect(context.Context) (*Report, error) {
	return nil, fmt.Errorf("%s collector not yet implemented (Postgres, MySQL and MSSQL ship first)", s.engine)
}

func (s *stubCollector) Close() error { return nil }
