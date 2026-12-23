package proxyserver

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Requests beyond the slots wait for one instead of failing, and one whose
// client gives up leaves the queue.
func TestServer_WaitsForSlot(t *testing.T) {
	var mu sync.Mutex
	now, most := 0, 0
	base := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Gives-Up") != "" {
			// Never answered, and not counted: once its client is gone the
			// slot is free, while this handler may still be running.
			_, _ = io.Copy(io.Discard, r.Body) // or the server does not see it leave
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		mu.Lock()
		now++
		most = max(most, now)
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		now--
		mu.Unlock()
		_, _ = io.WriteString(w, `{}`)
	}, 3)
	post := func(ctx context.Context, header ...string) (int, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", strings.NewReader(`{"messages":[]}`))
		req.Header.Set("Content-Type", "application/json")
		for _, h := range header {
			req.Header.Set(h, "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode, nil
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if code, err := post(context.Background()); err != nil || code != 200 {
				t.Errorf("%d, %v", code, err)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	time.Sleep(10 * time.Millisecond)
	start := time.Now()
	if _, err := post(ctx, "X-Gives-Up"); err == nil {
		t.Error("the request that gave up was answered")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("gave up after %v", took)
	}
	wg.Wait()
	if most > 3 {
		t.Errorf("%d requests at once with 3 slots", most)
	}
	if code, err := post(context.Background()); err != nil || code != 200 {
		t.Errorf("a slot was lost: %d, %v", code, err)
	}
}
