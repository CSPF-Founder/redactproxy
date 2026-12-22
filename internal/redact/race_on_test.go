//go:build race

package redact

// raceDetectorEnabled is true when this test binary was built with
// `go test -race`. Race instrumentation adds heavy per-memory-access
// overhead, so a performance regression guard's budget needs to scale
// with it separately from what actually distinguishes a genuine
// algorithmic regression; see slow_input_test.go.
const raceDetectorEnabled = true
