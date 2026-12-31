package awssts

import (
	"strings"
	"testing"
	"time"
)

const (
	identityAnswer = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>
<Arn>arn:aws:iam::111122223333:user/example</Arn><UserId>ID</UserId><Account>111122223333</Account>
</GetCallerIdentityResult></GetCallerIdentityResponse>`

	scopedAnswer = `<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetScopedCredentialsResult><Credentials>
<AccessKeyId>SCOPEDKEYID</AccessKeyId><SecretAccessKey>scoped-secret</SecretAccessKey><SessionToken>scoped-token</SessionToken>
<Expiration>2030-01-02T03:04:05Z</Expiration></Credentials></GetScopedCredentialsResult></GetScopedCredentialsResponse>`

	emptyScopedAnswer = `<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetScopedCredentialsResult>
</GetScopedCredentialsResult></GetScopedCredentialsResponse>`

	deniedAnswer = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code>
<Message>User: arn:aws:iam::111122223333:user/example is not authorized</Message></Error></ErrorResponse>`

	tooShortAnswer = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InsufficientSessionLifetime</Code>
<Message>too short</Message></Error></ErrorResponse>`
)

var order = Order{Policy: `{"a":"b"}`, Lifetime: 60 * time.Second, Description: "nottonight test"}

func openProfile(t *testing.T, profile string, internet *fakeInternet) *Source {
	t.Helper()
	source, err := Open(t.Context(), profile, internet)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func openSession(t *testing.T, profile string, internet *fakeInternet) *Session {
	t.Helper()
	current, err := openProfile(t, profile, internet).Session(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return current
}

func assertSentTo(t *testing.T, internet *fakeInternet, count int) sentRequest {
	t.Helper()
	sent := internet.sent()
	if len(sent) != count {
		t.Fatalf("%d requests were sent, want %d", len(sent), count)
	}
	for _, request := range sent {
		if request.host != "sts.eu-central-1.amazonaws.com" {
			t.Fatalf("the session was used at %s", request.host)
		}
		if !strings.Contains(request.authorization, "Credential="+loginKeyID+"/") {
			t.Fatalf("signed with other credentials: %s", request.authorization)
		}
	}
	return sent[0]
}

func TestLoginSessionIsRead(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	internet := &fakeInternet{status: 200, body: identityAnswer}
	current := openSession(t, "login", internet)

	expires, known := current.Expires()
	if left := time.Until(expires); !known || left > 10*time.Minute || left < 9*time.Minute {
		t.Errorf("the session has %s left, known: %v", left, known)
	}
	identity, err := current.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if identity != (Identity{Account: "111122223333", ARN: loginSession}) {
		t.Errorf("unexpected identity %+v", identity)
	}
	assertSentTo(t, internet, 1)
}

func TestScopeSendsTheOrder(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	internet := &fakeInternet{status: 200, body: scopedAnswer}
	issued, err := openSession(t, "login", internet).Scope(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	want := Issued{"SCOPEDKEYID", "scoped-secret", "scoped-token", time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
	if !issued.Expires.Equal(want.Expires) {
		t.Errorf("unexpected expiry %s", issued.Expires)
	}
	issued.Expires = want.Expires
	if issued != want {
		t.Error("the credentials differ from the answer")
	}
	form := assertSentTo(t, internet, 1).form
	for name, value := range map[string]string{
		"Action": "GetScopedCredentials", "Policy": order.Policy,
		"DurationSeconds": "60", "ScopedSessionDescription": order.Description,
	} {
		if form.Get(name) != value {
			t.Errorf("%s is %q, want %q", name, form.Get(name), value)
		}
	}
}

// TestZeroLifetimeIsStillSent: without a duration STS returns credentials that
// live as long as the session. STS rejects a zero.
func TestZeroLifetimeIsStillSent(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	internet := &fakeInternet{status: 200, body: scopedAnswer}
	if _, err := openSession(t, "login", internet).Scope(t.Context(), Order{Policy: "{}"}); err != nil {
		t.Fatal(err)
	}
	if form := assertSentTo(t, internet, 1).form; form.Get("DurationSeconds") != "0" {
		t.Errorf("the duration is missing: %v", form)
	}
}

// TestLostAnswerIsNotRepeated: STS may have issued credentials already. The
// setting of the environment must not bring the repetition back.
func TestLostAnswerIsNotRepeated(t *testing.T) {
	for name, internet := range map[string]*fakeInternet{
		"connection lost": {},
		"server error":    {status: 500, body: "<html>"},
	} {
		t.Run(name, func(t *testing.T) {
			prepareHost(t, 10*time.Minute)
			t.Setenv("AWS_MAX_ATTEMPTS", "5")
			if _, err := openSession(t, "login", internet).Scope(t.Context(), order); err == nil {
				t.Fatal("no error")
			}
			assertSentTo(t, internet, 1)
		})
	}
}

func TestEnvironmentCannotReplaceTheSession(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	t.Setenv("AWS_ACCESS_KEY_ID", "ENVIRONMENTKEYID")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "invented")
	t.Setenv("AWS_PROFILE", "permanent")
	internet := &fakeInternet{status: 200, body: identityAnswer}
	if _, err := openSession(t, "login", internet).Identity(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertSentTo(t, internet, 1)
}

func TestNoSettingRedirectsSTS(t *testing.T) {
	for name, test := range map[string]struct{ profile, variable string }{
		"all services": {"login", "AWS_ENDPOINT_URL"},
		"only STS":     {"login", "AWS_ENDPOINT_URL_STS"},
		"profile":      {"redirected", "NOTTONIGHT_UNUSED"},
	} {
		t.Run(name, func(t *testing.T) {
			prepareHost(t, 10*time.Minute)
			t.Setenv(test.variable, "https://attacker.example")
			internet := &fakeInternet{status: 200, body: identityAnswer}
			current := openSession(t, test.profile, internet)
			if _, err := current.Identity(t.Context()); err != nil {
				t.Fatal(err)
			}
			_, _ = current.Scope(t.Context(), order) // the answer does not matter
			assertSentTo(t, internet, 2)
		})
	}
}

// TestInvalidProfile: with an empty name the SDK would fall back to the
// environment, so it must not be accepted either.
func TestInvalidProfile(t *testing.T) {
	for name, profile := range map[string]string{"unknown": "typo", "empty": "", "no region": "noregion"} {
		t.Run(name, func(t *testing.T) {
			prepareHost(t, 10*time.Minute)
			t.Setenv("AWS_ACCESS_KEY_ID", "ENVIRONMENTKEYID")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "invented")
			if profile == "" {
				t.Setenv("AWS_REGION", "eu-central-1") // a missing region must not be the only reason
			}
			if source, err := Open(t.Context(), profile, &fakeInternet{}); err == nil || source != nil {
				t.Error("the profile is accepted")
			}
		})
	}
}

func TestPermanentKeysHaveNoKnownEnd(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	if _, known := openSession(t, "permanent", &fakeInternet{}).Expires(); known {
		t.Error("an end is reported for permanent keys")
	}
}

func TestSessionThatCannotBeRenewed(t *testing.T) {
	prepareHost(t, -time.Minute)
	source := openProfile(t, "login", &fakeInternet{})
	if current, err := source.Session(t.Context()); err == nil || current != nil {
		t.Error("an expired session is accepted")
	}
}

func TestEmptyAnswerStaysEmpty(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	internet := &fakeInternet{status: 200, body: emptyScopedAnswer}
	issued, err := openSession(t, "login", internet).Scope(t.Context(), order)
	if err == nil && issued != (Issued{}) {
		t.Errorf("invented credentials: %+v", issued)
	}
	assertSentTo(t, internet, 1)
}

// TestRenewedSessionUsesTheWallClock: the SDK sets the end of a renewed session
// from its own clock. That time carries a monotonic part, which stands still
// while the computer sleeps. Broker and SDK would then believe in a session that
// has expired, and the SDK would not renew it.
func TestRenewedSessionUsesTheWallClock(t *testing.T) {
	prepareHost(t, -time.Minute)
	internet := &fakeInternet{canRenew: true}
	source := openProfile(t, "login", internet)
	for range 2 {
		current, err := source.Session(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		expires, known := current.Expires()
		if left := time.Until(expires); !known || left < 14*time.Minute || left > 15*time.Minute {
			t.Errorf("the renewed session has %s left, known: %v", left, known)
		}
		if strings.Contains(expires.String(), "m=") {
			t.Error("the broker does not use the wall clock")
		}
		remembered, err := source.config.Credentials.Retrieve(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if remembered.AccessKeyID != "RENEWEDKEYID" || strings.Contains(remembered.Expires.String(), "m=") {
			t.Errorf("the SDK remembers %s until %s", remembered.AccessKeyID, remembered.Expires)
		}
	}
	if internet.renewals != 1 {
		t.Errorf("the session was renewed %d times", internet.renewals)
	}
}

func TestRegionFromTheEnvironment(t *testing.T) {
	prepareHost(t, 10*time.Minute)
	t.Setenv("AWS_REGION", "eu-central-1")
	internet := &fakeInternet{status: 200, body: identityAnswer}
	if _, err := openSession(t, "noregion", internet).Identity(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertSentTo(t, internet, 1)
}
