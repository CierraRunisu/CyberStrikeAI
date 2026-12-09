package evidence

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"
)

type captureTransport struct {
	next     http.RoundTripper
	identity func(context.Context) Identity
	secrets  []string
}

func WrapTransport(next http.RoundTripper, identity func(context.Context) Identity, secrets ...string) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return &captureTransport{next, identity, secrets}
}
func (t *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s := Default()
	if !s.Enabled("llm") {
		return t.next.RoundTrip(req)
	}
	limit := s.Config().MaxBodyBytes
	payload := Payload{RequestHeaders: req.Header.Clone()}
	if req.GetBody != nil {
		if body, e := req.GetBody(); e == nil {
			payload.Request, _ = io.ReadAll(io.LimitReader(body, int64(limit)+1))
			body.Close()
		}
	}
	identity := IdentityFrom(req.Context())
	if t.identity != nil {
		identity = t.identity(req.Context())
	}
	r := Record{Identity: identity, Kind: "llm", Source: "go_model", Method: req.Method, URL: req.URL.String()}
	start := time.Now()
	resp, e := t.next.RoundTrip(req)
	save := func(p Payload) {
		p.Request = redactBytes(p.Request, t.secrets)
		p.Response = redactBytes(p.Response, t.secrets)
		for _, headers := range []http.Header{p.RequestHeaders, p.ResponseHeaders} {
			for k, values := range headers {
				for i, value := range values {
					masked := string(redactBytes([]byte(value), t.secrets))
					for _, secret := range t.secrets {
						if secret != "" && value == secret {
							masked = "[REDACTED]"
							break
						}
					}
					headers[k][i] = masked
				}
			}
		}
		r.URL = string(redactBytes([]byte(r.URL), t.secrets))
		r.DurationMS = time.Since(start).Milliseconds()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 3*time.Second)
		defer cancel()
		_, _ = s.Save(ctx, r, p)
	}
	if e != nil {
		save(payload)
		return resp, e
	}
	r.Status = resp.StatusCode
	payload.ResponseHeaders = resp.Header.Clone()
	resp.Body = &captureBody{ReadCloser: resp.Body, limit: limit, payload: payload, save: save}
	return resp, nil
}

type captureBody struct {
	io.ReadCloser
	mu      sync.Mutex
	once    sync.Once
	limit   int
	payload Payload
	save    func(Payload)
}

func (b *captureBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	b.mu.Lock()
	left := b.limit + 1 - len(b.payload.Response)
	if left > n {
		left = n
	}
	if left > 0 {
		b.payload.Response = append(b.payload.Response, p[:left]...)
	}
	b.mu.Unlock()
	if e != nil {
		b.finish()
	}
	return n, e
}
func (b *captureBody) Close() error { e := b.ReadCloser.Close(); b.finish(); return e }
func (b *captureBody) finish() {
	b.once.Do(func() { b.mu.Lock(); p := b.payload; b.mu.Unlock(); b.save(p) })
}
