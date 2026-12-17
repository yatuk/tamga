package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSignBedrockRequestAttachesHeaders(t *testing.T) {
	body := []byte(`{"prompt":"hello"}`)
	req, err := http.NewRequest(http.MethodPost,
		"https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-sonnet/invoke",
		io.NopCloser(bytes.NewReader(body)))
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	creds := SigV4Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		Region:          "us-east-1",
		Service:         "bedrock",
	}
	signBedrockRequest(req, body, creds, time.Date(2026, time.April, 17, 12, 0, 0, 0, time.UTC))

	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260417/us-east-1/bedrock/aws4_request") {
		t.Fatalf("auth header malformed: %q", auth)
	}
	if !strings.Contains(auth, "SignedHeaders=") {
		t.Fatalf("missing SignedHeaders: %q", auth)
	}
	if !strings.Contains(auth, "Signature=") {
		t.Fatalf("missing Signature: %q", auth)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20260417T120000Z" {
		t.Fatalf("x-amz-date = %q", got)
	}
	if got := req.Header.Get("X-Amz-Content-Sha256"); len(got) != 64 {
		t.Fatalf("x-amz-content-sha256 malformed: %q", got)
	}
}

func TestSignBedrockRequestNoCredsNoop(t *testing.T) {
	body := []byte(`{}`)
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/", bytes.NewReader(body))
	signBedrockRequest(req, body, SigV4Credentials{}, time.Now())
	if req.Header.Get("Authorization") != "" {
		t.Fatalf("expected no Authorization when creds empty")
	}
}

func TestBedrockCredentialsFromEnv(t *testing.T) {
	orig := envLookup
	t.Cleanup(func() { envLookup = orig })
	envs := map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKID",
		"AWS_SECRET_ACCESS_KEY": "sekret",
		"AWS_REGION":            "eu-west-1",
		"AWS_SESSION_TOKEN":     "token",
	}
	envLookup = func(k string) string { return envs[k] }

	c, ok := bedrockCredentials()
	if !ok {
		t.Fatalf("expected creds ok")
	}
	if c.AccessKeyID != "AKID" || c.Region != "eu-west-1" || c.SessionToken != "token" {
		t.Fatalf("unexpected creds: %+v", c)
	}
}

// A model id holds a colon ("anthropic.claude-3-haiku-20240307-v1:0"), which
// SigV4 signs as %3A, and as %253A when the path was sent as %3A: every
// service but S3 encodes the path as it is on the wire once more. The
// signatures below are those of botocore 1.45.2 (SigV4Auth) for the same
// request and time, so the signer is held to what AWS verifies, not to
// itself.
func TestSignBedrockRequestMatchesBotocore(t *testing.T) {
	body := []byte(`{"anthropic_version":"bedrock-2023-05-31","max_tokens":16,"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]}`)
	creds := SigV4Credentials{
		AccessKeyID:     "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		Region:          "us-east-1",
		Service:         "bedrock",
	}
	for _, tc := range []struct {
		name, target, signature string
	}{
		{"colon in the path", "/model/anthropic.claude-3-haiku-20240307-v1:0/invoke",
			"60300c8bedb398f6011b92161519fa19fcd1daa092014c20663331deff79e4bb"},
		{"colon sent as %3A", "/model/anthropic.claude-3-haiku-20240307-v1%3A0/invoke",
			"7fdbf7d67a1fa7a2f13b41c0bc61f5c5f14314ce8c856aad71209e105a578943"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost,
				"https://bedrock-runtime.us-east-1.amazonaws.com"+tc.target, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			signBedrockRequest(req, body, creds, time.Date(2026, time.April, 17, 12, 0, 0, 0, time.UTC))
			want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260417/us-east-1/bedrock/aws4_request, " +
				"SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=" + tc.signature
			if got := req.Header.Get("Authorization"); got != want {
				t.Fatalf("Authorization = %q\nwant            %q", got, want)
			}
		})
	}
}
