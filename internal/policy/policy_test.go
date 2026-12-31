package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	account      = "111122223333"
	otherAccount = "444455556666"
)

// request builds a policy with one statement from raw JSON members.
func request(members string) string {
	return `{"Version":"2012-10-17","Statement":[{` + members + `}]}`
}

func allow(action string) string {
	return request(fmt.Sprintf(`"Effect":"Allow","Action":%q,"Resource":"*"`, action))
}

func withResource(resource string) string {
	return request(fmt.Sprintf(`"Effect":"Allow","Action":"s3:PutObject","Resource":%q`, resource))
}

func withCondition(condition string) string {
	return request(`"Effect":"Allow","Action":"s3:PutObject","Resource":"*","Condition":` + condition)
}

func assertRejected(t *testing.T, raw string) {
	t.Helper()
	validated, err := Validate([]byte(raw), account)
	if err == nil {
		t.Fatalf("accepted: %s", raw)
	}
	if validated.IsValid() || validated.Document() != "" {
		t.Fatalf("rejected policy still carries a usable result: %s", raw)
	}
}

func mustValidate(t *testing.T, raw string) Validated {
	t.Helper()
	validated, err := Validate([]byte(raw), account)
	if err != nil {
		t.Fatalf("rejected %s: %v", raw, err)
	}
	return validated
}

func TestGeneratesDocumentWithAccountCondition(t *testing.T) {
	raw := `{
		"Statement": [
			{"Resource": "arn:aws:s3:::bucket/*", "Action": "s3:PutObject", "Effect": "Allow"},
			{"Effect": "Allow", "Action": ["sqs:SendMessage"], "Resource": ["arn:aws:sqs:eu-central-1:111122223333:a&b"],
			 "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-central-1"}}}
		],
		"Version": "2012-10-17"
	}`
	want := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::bucket/*"],` +
		`"Condition":{"StringEquals":{"aws:ResourceAccount":["111122223333"]}}},` +
		`{"Effect":"Allow","Action":["sqs:SendMessage"],"Resource":["arn:aws:sqs:eu-central-1:111122223333:a&b"],` +
		`"Condition":{"StringEquals":{"aws:RequestedRegion":["eu-central-1"],"aws:ResourceAccount":["111122223333"]}}}]}`

	validated := mustValidate(t, raw)
	if validated.Document() != want {
		t.Errorf("document\n got %s\nwant %s", validated.Document(), want)
	}
	if !validated.IsValid() || validated.Account() != account {
		t.Error("result is not marked as valid for the account")
	}
}

func TestValidatingTheDocumentAgainChangesNothing(t *testing.T) {
	first := mustValidate(t, withCondition(`{"ArnEquals":{"aws:SourceArn":"arn:aws:s3:::b"}}`))
	second := mustValidate(t, first.Document())
	if first.Document() != second.Document() {
		t.Errorf("document changed:\n%s\n%s", first.Document(), second.Document())
	}
	if _, err := Validate([]byte(first.Document()), otherAccount); err == nil {
		t.Error("document for one account was accepted for another")
	}
}

func TestZeroValueIsInvalid(t *testing.T) {
	var forged Validated
	if forged.IsValid() || forged.Document() != "" || forged.Account() != "" {
		t.Error("zero value looks valid")
	}
}

func TestStatementsAreCopies(t *testing.T) {
	validated := mustValidate(t, withCondition(`{"StringEquals":{"aws:RequestedRegion":"eu-central-1"}}`))
	statements := validated.Statements()
	statements[0].Actions[0] = "iam:PassRole"
	statements[0].Resources[0] = "changed"
	statements[0].Conditions[0].Values[0] = "changed"
	again := validated.Statements()[0]
	if again.Actions[0] != "s3:PutObject" || again.Resources[0] != "*" || again.Conditions[0].Values[0] == "changed" {
		t.Error("caller can change a validated policy")
	}
}

func TestStatementsMatchTheDocument(t *testing.T) {
	statement := mustValidate(t, allow("s3:PutObject")).Statements()[0]
	want := Condition{Operator: "StringEquals", Key: "aws:ResourceAccount", Values: []string{account}}
	if len(statement.Conditions) != 1 || fmt.Sprint(statement.Conditions[0]) != fmt.Sprint(want) {
		t.Errorf("account condition is not visible: %v", statement.Conditions)
	}
}

func TestRejectsInexactActions(t *testing.T) {
	for _, action := range []string{
		"", "*", "s3", "s3:", ":PutObject", "s3:*", "s3:Put*", "s3:PutObjec?", "*:PutObject",
		"s3:Put Object", " s3:PutObject", "s3:PutObject ", "s3:Put:Object", "s3:${x}",
	} {
		t.Run(action, func(t *testing.T) { assertRejected(t, allow(action)) })
	}
}

func TestRejectsBlockedActions(t *testing.T) {
	for _, action := range []string{
		// Services that manage access or the audit trail.
		"iam:PassRole", "iam:GetRole", "sts:AssumeRole", "sts:GetScopedCredentials",
		"organizations:LeaveOrganization", "cloudtrail:StopLogging", "cloudtrail:LookupEvents",
		// Deletion of data and backups.
		"s3:DeleteObject", "dynamodb:DeleteTable", "rds:DeleteDBSnapshot", "backup:DeleteRecoveryPoint",
		"ec2:TerminateInstances", "sqs:PurgeQueue", "kms:ScheduleKeyDeletion", "s3:PutLifecycleConfiguration",
		"dynamodb:BatchWriteItem", "dynamodb:PartiQLDelete", "dynamodb:UpdateTimeToLive", "logs:PutRetentionPolicy",
		// Indirect paths named in FR-12.
		"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:CreateFunction",
		"ssm:SendCommand", "ssm:StartSession", "ssm:StartAutomationExecution",
		"ecs:ExecuteCommand", "ecs:RunTask", "ecs:RegisterTaskDefinition",
		"cloudformation:UpdateStack", "cloudformation:ExecuteChangeSet", "cloudformation:CreateResource",
		"codebuild:StartBuild", "states:UpdateStateMachine",
		"eks:CreateAccessEntry", "eks:AssociateAccessPolicy", "eks:AccessKubernetesApi",
		// Secrets.
		"secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue",
		"ssm:GetParameter", "ssm:GetParametersByPath",
		// Opening access for others.
		"lambda:AddPermission", "sns:AddPermission", "dynamodb:PutResourcePolicy",
		"s3:PutBucketPolicy", "kms:CreateGrant", "ec2:ModifySnapshotAttribute", "ram:CreateResourceShare",
	} {
		for _, spelling := range []string{action, strings.ToUpper(action), strings.ToLower(action)} {
			t.Run(spelling, func(t *testing.T) { assertRejected(t, allow(spelling)) })
		}
	}
}

func TestBlockedActionIsFoundAnywhere(t *testing.T) {
	assertRejected(t, request(`"Effect":"Allow","Action":["s3:PutObject","iam:PassRole"],"Resource":"*"`))
	assertRejected(t, `{"Version":"2012-10-17","Statement":[`+
		`{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"},`+
		`{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}`)
}

func TestAcceptsOrdinaryWork(t *testing.T) {
	for _, action := range []string{
		"s3:GetObject", "s3:PutObject", "dynamodb:Query", "dynamodb:PutItem", "lambda:InvokeFunction",
		"states:StartExecution", "sqs:SendMessage", "cloudformation:DescribeStacks", "codebuild:BatchGetBuilds",
		"eks:DescribeCluster", "ssm:DescribeParameters", "kms:Decrypt", "cognito-idp:AdminGetUser",
	} {
		t.Run(action, func(t *testing.T) { mustValidate(t, allow(action)) })
	}
}

func TestResources(t *testing.T) {
	for _, resource := range []string{
		"*", "arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/a:b", "arn:aws-us-gov:s3:::bucket",
		"arn:aws:dynamodb:eu-central-1:111122223333:table/x", "arn:aws:logs:*:111122223333:log-group:/aws/*",
	} {
		t.Run("accept "+resource, func(t *testing.T) { mustValidate(t, withResource(resource)) })
	}
	for _, resource := range []string{
		"", "**", "?", "bucket", "arn:*", "arn:aws:s3", "arn:aws:s3:::", "arn:*:s3:::bucket", "arn:aws:*:::bucket",
		"arn:aws:sqs:eu-central-1:444455556666:q", "arn:aws:sqs:eu-central-1:*:q", "arn:aws:sqs:eu-central-1:11112222333?:q",
		"arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:s3:::${aws:username}", "ARN:aws:s3:::bucket",
	} {
		t.Run("reject "+resource, func(t *testing.T) { assertRejected(t, withResource(resource)) })
	}
}

func TestConditions(t *testing.T) {
	for _, condition := range []string{
		`{"StringEquals":{"aws:RequestedRegion":["eu-central-1","eu-west-1"]}}`,
		`{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":"tenant-1"}}`,
		`{"StringEquals":{"aws:ResourceAccount":"111122223333"}}`,
		`{"StringEquals":{"aws:ResourceTag/Team Name":"a"}}`,
	} {
		t.Run("accept "+condition, func(t *testing.T) { mustValidate(t, withCondition(condition)) })
	}
	for _, condition := range []string{
		`null`, `[]`, `{}`, `{"StringEquals":{}}`, `{"StringEquals":null}`,
		`{"StringEquals":{"aws:RequestedRegion":[]}}`, `{"StringEquals":{"aws:RequestedRegion":true}}`,
		`{"StringEquals":{"aws:RequestedRegion":"a","aws:RequestedRegion":"b"}}`,
		`{"StringEquals":{"aws:RequestedRegion":"a","AWS:requestedregion":"b"}}`,
		`{"StringEquals":{"aws:RequestedRegion":"a","aws:requestedregion":"b"}}`,
		`{"StringEquals":{"aws:RequestedRegion":"${aws:PrincipalTag/x}"}}`,
		`{"StringEquals":{"":"a"}}`, `{"StringEquals":{"nocolon":"a"}}`,
		`{"stringequals":{"aws:RequestedRegion":"a"}}`,
		`{"StringLike":{"aws:RequestedRegion":"*"}}`,
		`{"StringEqualsIfExists":{"aws:RequestedRegion":"a"}}`,
		`{"ForAnyValue:StringEquals":{"aws:TagKeys":"a"}}`,
		`{"StringNotEquals":{"aws:RequestedRegion":"a"}}`,
		`{"StringEquals":{"aws:ResourceAccount":"444455556666"}}`,
		`{"StringEquals":{"aws:ResourceAccount":["111122223333","444455556666"]}}`,
		`{"StringEquals":{"AWS:RESOURCEACCOUNT":"111122223333"}}`,
		`{"ArnEquals":{"aws:ResourceAccount":"111122223333"}}`,
		`{"ForAllValues:StringEquals":{"aws:ResourceAccount":"111122223333"}}`,
	} {
		t.Run("reject "+condition, func(t *testing.T) { assertRejected(t, withCondition(condition)) })
	}
}

func TestSizeLimitCountsTheGeneratedDocument(t *testing.T) {
	const prefix = "arn:aws:s3:::"
	overhead := len(mustValidate(t, withResource(prefix+"x")).Document()) - 1
	fits := strings.Repeat("x", 2048-overhead)
	if size := len(mustValidate(t, withResource(prefix+fits)).Document()); size != 2048 {
		t.Fatalf("expected exactly 2048 characters, got %d", size)
	}
	assertRejected(t, withResource(prefix+fits+"x"))
	assertRejected(t, strings.Repeat(" ", 1<<20)+allow("s3:PutObject"))
}

func TestRejectsInvalidAccount(t *testing.T) {
	for _, invalid := range []string{"", "*", "1111", "11112222333x", "1111222233334", "111122223333\n"} {
		if _, err := Validate([]byte(allow("s3:PutObject")), invalid); err == nil {
			t.Errorf("accepted account %q", invalid)
		}
	}
}

func FuzzValidate(f *testing.F) {
	f.Add([]byte(allow("s3:PutObject")))
	f.Add([]byte(withCondition(`{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":["a","b"]}}`)))
	f.Add([]byte(withResource("arn:aws:sqs:eu-central-1:111122223333:q")))
	f.Fuzz(func(t *testing.T, raw []byte) {
		validated, err := Validate(raw, account)
		if err != nil {
			return
		}
		document := validated.Document()
		if len(document) > 2048 || !json.Valid([]byte(document)) {
			t.Fatalf("bad document: %q", document)
		}
		for _, statement := range validated.Statements() {
			if !hasAccountCondition(statement) {
				t.Fatalf("statement without account condition: %q", document)
			}
		}
		again, err := Validate([]byte(document), account)
		if err != nil || again.Document() != document {
			t.Fatalf("not idempotent: %q, %v", document, err)
		}
	})
}

func hasAccountCondition(statement Statement) bool {
	for _, condition := range statement.Conditions {
		if condition.Operator == "StringEquals" && condition.Key == "aws:ResourceAccount" {
			return len(condition.Values) == 1 && condition.Values[0] == account
		}
	}
	return false
}
