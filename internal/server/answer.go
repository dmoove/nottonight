package server

import (
	"encoding/json/v2"
	"net/http"
	"time"
)

// answer is a complete answer to the sandbox.
type answer struct {
	status      int
	contentType string
	body        []byte
}

// refusal is the answer to everything that is not the fault of the content. Its
// text is always the same (FR-07), so it does not tell the agent the cause.
func refusal(status int) answer { return rejection(status, "Not tonight.") }

// rejection tells the sandbox what is wrong with its request. The problem must
// not contain anything that the sandbox does not know already.
func rejection(status int, problem string) answer {
	return answer{status: status, contentType: "text/plain; charset=utf-8", body: []byte(problem + "\n")}
}

// processCredentials is the format that AWS defines for credential_process. The
// client only has to pass it on.
type processCredentials struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

// handOut is the only place where secrets are read. It must only be called after
// the issuance was recorded.
func handOut(issued credentials) answer {
	body, err := json.Marshal(processCredentials{
		Version:         1,
		AccessKeyID:     issued.AccessKeyID(),
		SecretAccessKey: issued.SecretAccessKey(),
		SessionToken:    issued.SessionToken(),
		Expiration:      issued.Expires().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return refusal(http.StatusForbidden)
	}
	return answer{status: http.StatusOK, contentType: "application/json", body: body}
}

// write sends the answer. No header permits a web page to read it (CORS).
func (a answer) write(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", a.contentType)
	header.Set("X-Content-Type-Options", "nosniff")
	// The proxy of the sandbox sees the answer and must not keep credentials.
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(a.status)
	// If the client is gone, the credentials expire unused.
	_, _ = w.Write(a.body)
}
