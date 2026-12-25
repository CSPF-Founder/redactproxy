package proxyserver

import (
	"bytes"
	"net/http"
	"sync"
	"time"
)

// keepAliveAfter is how long the agent may hear nothing while frames from
// the provider are held back. A variable so a test can shorten it.
var keepAliveAfter = 15 * time.Second

const keepAlive = "event: ping\ndata: {\"type\":\"ping\"}\n\n"

// keepAliveWriter is the agent's side of a Messages stream. What is written goes
// out at Flush, a whole frame at a time, so that a keep-alive never lands
// inside one. A keep-alive is sent only for what this proxy itself holds
// back: a provider that has gone quiet must look quiet to the agent too.
type keepAliveWriter struct {
	http.ResponseWriter
	flusher http.Flusher

	mu    sync.Mutex
	buf   bytes.Buffer
	last  time.Time // when the agent last got something
	heard bool      // whether the provider sent something since
	done  chan struct{}
	ended sync.WaitGroup
}

func newKeepAliveWriter(w http.ResponseWriter, flusher http.Flusher) *keepAliveWriter {
	k := &keepAliveWriter{ResponseWriter: w, flusher: flusher, last: time.Now(), done: make(chan struct{})}
	after := keepAliveAfter
	k.ended.Go(func() {
		tick := time.NewTicker(after / 4)
		defer tick.Stop()
		for {
			select {
			case <-k.done:
				return
			case <-tick.C:
				k.mu.Lock()
				if k.heard && k.buf.Len() == 0 && time.Since(k.last) >= after {
					_, _ = k.buf.WriteString(keepAlive)
					k.send()
				}
				k.mu.Unlock()
			}
		}
	})
	return k
}

// stop ends the keep-alives. The ResponseWriter must not be used once the
// request's handler has returned.
func (k *keepAliveWriter) stop() {
	close(k.done)
	k.ended.Wait()
}

// received notes that a frame came from the provider.
func (k *keepAliveWriter) received() {
	k.mu.Lock()
	k.heard = true
	k.mu.Unlock()
}

// comment passes a comment line of the provider's on.
func (k *keepAliveWriter) comment(line string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, _ = k.buf.WriteString(line + "\n\n")
	k.send()
}

func (k *keepAliveWriter) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.buf.Write(p)
}

func (k *keepAliveWriter) Flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.send()
}

func (k *keepAliveWriter) send() {
	_, _ = k.ResponseWriter.Write(k.buf.Bytes()) // see writeSSEFrame
	k.buf.Reset()
	k.flusher.Flush()
	k.last, k.heard = time.Now(), false
}
