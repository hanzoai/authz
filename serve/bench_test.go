package serve_test

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"hanzo.ai/authz/serve"
	luxlog "lux.network/log"
	"zap-proto.io/zip"
)

func BenchmarkServeCheck(b *testing.B) {
	app := zip.New(zip.Config{AppName: "authz-bench"})
	if err := serve.Use(app, luxlog.NewNoOpLogger()); err != nil {
		b.Fatal(err)
	}
	payload := []byte(body("u1", "write", "acme/prod/web",
		grant("u1", "acme/dev", "member", time.Time{}),
		grant("u1", "acme/staging", "member", time.Time{}),
		grant("u1", "acme/prod", "admin", time.Time{}),
		grant("u2", "acme", "owner", time.Time{}),
	))

	b.ReportAllocs()
	for b.Loop() {
		req, err := http.NewRequest(http.MethodPost, "/v1/iam/authz/check", bytes.NewReader(payload))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Org-Id", "acme")
		resp, err := app.Test(req)
		if err != nil {
			b.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status = %d", resp.StatusCode)
		}
	}
}
