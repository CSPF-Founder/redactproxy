package redact

import "testing"

func TestCSRFTokens(t *testing.T) {
	v := "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
	laravel := "eyJpdiI6IkFiQ2RFZkdoSWpLbE1uT3AiLCJ2YWx1ZSI6IlhZWiIsIm1hYyI6IjEyMyJ9"
	asp := "CfDJ8NrAkS7xY2bQ9wE4tU6iO0pL3kJ5hG8fD1sA"
	amz := "FwoGZXIvYXdzEBYaDKq7Zp3mN8vL2xR5tCKvAc9dW1eF6gH4jK0lQ"
	runLeakCases(t, []leakCase{
		{"header", "X-CSRF-Token: " + v, []string{v}, []string{"X-CSRF-Token: "}},
		{"python dict", `{'X-CSRFToken': '` + v + `'}`, []string{v}, nil},
		{"django cookie", "Cookie: csrftoken=" + v + "; a=b", []string{v}, []string{"; a=b"}},
		{"form body", "csrfmiddlewaretoken=" + v + "&u=x", []string{v}, []string{"&u=x"}},
		{"laravel cookie", "XSRF-TOKEN=" + laravel + "%3D; path=/", []string{laravel}, []string{"%3D; path=/"}},
		{"asp.net field", `<input name="__RequestVerificationToken" type="hidden" value="` + asp + `" />`, []string{asp}, []string{`type="hidden" value="`}},
		{"rails meta", `<meta name="csrf-token" content="` + v + `==" />`, []string{v}, nil},
		{"rails field", `<input type="hidden" name="authenticity_token" value="` + v + `">`, []string{v}, nil},
		{"aws header", "X-Amz-Security-Token: " + amz, []string{amz}, []string{"X-Amz-Security-Token: "}},
		{"aws query", "&X-Amz-Security-Token=" + amz + "%2Bab%3D&X-Amz-Date=1", []string{amz}, []string{"&X-Amz-Date=1"}},
	})
	runLeakCases(t, same(
		"X-CSRF-Token: {{ csrf_token }}", "csrf_token = generate_csrf_token_for_session()", "csrf_token=abc123",
		"xsrf-token: my-long-token-header-name-v2", `<meta name="csrf-param" content="authenticity_token" />`,
	))
}
