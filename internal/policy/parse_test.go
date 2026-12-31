package policy

import (
	"strings"
	"testing"
)

func TestRejectsAmbiguousOrUnknownStructure(t *testing.T) {
	valid := `"Effect":"Allow","Action":"s3:PutObject","Resource":"*"`
	statement := `{` + valid + `}`
	cases := map[string]string{
		"empty input":             ``,
		"not an object":           `[]`,
		"null":                    `null`,
		"broken JSON":             `{"Version":`,
		"trailing object":         request(valid) + `{}`,
		"trailing text":           request(valid) + ` x`,
		"unknown top element":     `{"Version":"2012-10-17","Id":"x","Statement":[` + statement + `]}`,
		"missing version":         `{"Statement":[` + statement + `]}`,
		"old version":             `{"Version":"2008-10-17","Statement":[` + statement + `]}`,
		"version is null":         `{"Version":null,"Statement":[` + statement + `]}`,
		"missing statement":       `{"Version":"2012-10-17"}`,
		"no statements":           `{"Version":"2012-10-17","Statement":[]}`,
		"statements are null":     `{"Version":"2012-10-17","Statement":null}`,
		"statement is null":       `{"Version":"2012-10-17","Statement":[null]}`,
		"duplicate top element":   `{"Version":"2012-10-17","Statement":[` + statement + `],"Statement":[` + statement + `]}`,
		"duplicate action":        request(valid + `,"Action":"s3:GetObject"`),
		"escaped duplicate":       request(valid + `,"\u0041ction":"s3:GetObject"`),
		"lower case element":      request(`"Effect":"Allow","action":"s3:PutObject","Resource":"*"`),
		"extra lower case":        request(valid + `,"action":"iam:PassRole"`),
		"Sid":                     request(valid + `,"Sid":"HarmlessRead"`),
		"NotAction":               request(`"Effect":"Allow","NotAction":"s3:PutObject","Resource":"*"`),
		"NotResource":             request(`"Effect":"Allow","Action":"s3:PutObject","NotResource":"*"`),
		"Principal":               request(valid + `,"Principal":"*"`),
		"Deny":                    request(`"Effect":"Deny","Action":"s3:PutObject","Resource":"*"`),
		"lower case effect":       request(`"Effect":"allow","Action":"s3:PutObject","Resource":"*"`),
		"missing effect":          request(`"Action":"s3:PutObject","Resource":"*"`),
		"missing action":          request(`"Effect":"Allow","Resource":"*"`),
		"missing resource":        request(`"Effect":"Allow","Action":"s3:PutObject"`),
		"empty action list":       request(`"Effect":"Allow","Action":[],"Resource":"*"`),
		"empty resource list":     request(`"Effect":"Allow","Action":"s3:PutObject","Resource":[]`),
		"null action":             request(`"Effect":"Allow","Action":null,"Resource":"*"`),
		"null in list":            request(`"Effect":"Allow","Action":["s3:PutObject",null],"Resource":"*"`),
		"number in list":          request(`"Effect":"Allow","Action":["s3:PutObject",1],"Resource":"*"`),
		"nested list":             request(`"Effect":"Allow","Action":[["s3:PutObject"]],"Resource":"*"`),
		"resource is object":      request(`"Effect":"Allow","Action":"s3:PutObject","Resource":{}`),
		"second statement broken": `{"Version":"2012-10-17","Statement":[` + statement + `,{"Effect":"Allow"}]}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) { assertRejected(t, raw) })
	}
}

func TestRejectsUnprintableCharacters(t *testing.T) {
	for name, resource := range map[string]string{
		"escape sequence":     `arn:aws:s3:::b\u001b[2K`,
		"newline":             `arn:aws:s3:::b\nApproved`,
		"right-to-left":       `arn:aws:s3:::b\u202e`,
		"zero width":          "arn:aws:s3:::b\u200b",
		"latin supplement":    "arn:aws:s3:::\u00fc",
		"invalid UTF-8":       "arn:aws:s3:::\xff",
		"delete character":    `arn:aws:s3:::b\u007f`,
		"lonely surrogate":    `arn:aws:s3:::b\ud800`,
		"non-breaking spaces": "arn:aws:s3:::b\u00a0",
	} {
		t.Run(name, func(t *testing.T) {
			assertRejected(t, request(`"Effect":"Allow","Action":"s3:PutObject","Resource":"`+resource+`"`))
		})
	}
}

func TestErrorsDoNotContainControlCharacters(t *testing.T) {
	_, err := Validate([]byte(request(`"Effect":"Allow","Action":"s3:\u001b[2K","Resource":"*"`)), account)
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("unsafe error text: %v", err)
	}
}
