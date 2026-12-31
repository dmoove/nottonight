package issuer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// maxDocumentLength is the limit of sts:GetScopedCredentials.
const maxDocumentLength = 2048

// baselineStatement is one statement of the baseline policy. The agent cannot
// influence any of it.
//
// policy.Validate cannot check this policy: FR-05 forbids wildcards and denies
// in requests, and without them the baseline would not fit into the limit. The
// tests of this file check it instead.
type baselineStatement struct {
	Effect   string
	Action   []string
	Resource []string
	// Condition maps operator to key to value.
	Condition map[string]map[string]string `json:",omitempty"`
}

// baselineDocument returns the policy of the baseline credentials, bound to the
// account (FR-02). It returns an error instead of a policy over the limit.
func baselineDocument(account string) (string, error) {
	return encodeBaseline(baselineStatements(account))
}

// encodeBaseline writes the document that is sent to STS. It rejects a document
// over the limit here, so that the broker does not even start with it.
func encodeBaseline(statements []baselineStatement) (string, error) {
	document := struct {
		Version   string
		Statement []baselineStatement
	}{"2012-10-17", statements}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return "", fmt.Errorf("generate baseline policy: %w", err)
	}
	text := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	if len(text) > maxDocumentLength {
		return "", fmt.Errorf("baseline policy has %d characters, limit is %d", len(text), maxDocumentLength)
	}
	return string(text), nil
}

// baselineStatements returns the policy: reads that are useful for diagnosis,
// without secrets and stored data (T12). Everything that is not listed is
// denied, including all of sts: a role session obtained through it would not
// inherit the restriction (T3).
func baselineStatements(account string) []baselineStatement {
	return []baselineStatement{
		{
			Effect:   "Allow",
			Action:   slices.Concat(coreReads(), otherReads()),
			Resource: []string{"*"},
			// Resource policies can allow access from other accounts. This
			// condition keeps the credentials inside the customer account
			// (FR-10, T16).
			Condition: map[string]map[string]string{
				"StringEquals": {"aws:ResourceAccount": account},
			},
		},
		{
			// ec2:Describe* also matches reads that return secrets: user data,
			// and the pre-shared keys of VPN connections. Three denies are
			// shorter than a list of all harmless reads. They have no condition,
			// so they always apply.
			Effect: "Deny",
			Action: []string{
				"ec2:DescribeInstanceAttribute",
				"ec2:DescribeLaunchTemplateVersions",
				"ec2:DescribeVpnConnections",
			},
			Resource: []string{"*"},
		},
		{
			// API Gateway has a single action for all reads, including the values
			// of API keys. Only the resource tells them apart. The ARNs name the
			// partition "aws", which is why checkIdentity rejects all others.
			Effect: "Deny",
			Action: []string{"apigateway:GET"},
			Resource: []string{
				"arn:aws:apigateway:*::/apikeys*",
				"arn:aws:apigateway:*::/usageplans/*/keys*",
			},
		},
	}
}

// coreReads returns the reads of the services that a diagnosis always needs.
// Where a wildcard would match a write or a sensitive read, it is narrower.
func coreReads() []string {
	return []string{
		// The values of API keys are denied separately.
		"apigateway:GET",
		// Stacks, events and templates.
		"cloudformation:Describe*",
		"cloudformation:Get*",
		"cloudformation:List*",
		// Not Get*: GetSpaceCredentials returns credentials.
		"cloudwatch:Describe*",
		"cloudwatch:GetDashboard",
		"cloudwatch:GetMetric*",
		"cloudwatch:List*",
		// Tables, but no items: no GetItem, Query or Scan.
		"dynamodb:Describe*",
		"dynamodb:List*",
		// Not Get*: it returns passwords and console output.
		"ec2:Describe*",
		"ecs:Describe*",
		"ecs:List*",
		"events:Describe*",
		"events:List*",
		// Who may do what. IAM returns no secret keys in reads.
		"iam:Get*",
		"iam:List*",
		// Not GetFunction: it returns a download link for the code.
		"lambda:GetFunctionC*",
		"lambda:GetPolicy",
		"lambda:List*",
		// Log contents are readable on purpose. Debugging needs them, and T12
		// accepts the risk. StartQuery only starts a search.
		"logs:Describe*",
		"logs:FilterLogEvents",
		"logs:Get*",
		"logs:List*",
		"logs:StartQuery",
		// Not Download*: it returns the log files of databases.
		"rds:Describe*",
		"rds:List*",
		// Settings and object names, but no contents: no GetObject.
		"s3:GetBucket*",
		"s3:GetEncryptionConfiguration",
		"s3:GetLifecycleConfiguration",
		"s3:ListAllMyBuckets",
		"s3:ListBucket*",
		"sns:Get*",
		"sns:List*",
		// Not ReceiveMessage: messages are stored data.
		"sqs:Get*",
		"sqs:List*",
		// Input and output of executions stay readable (T12).
		"states:Describe*",
		"states:GetExecutionHistory",
		"states:List*",
	}
}

// otherReads returns the reads of services that are often involved in a problem.
func otherReads() []string {
	return []string{
		// Not GetCertificate and ExportCertificate; metadata is enough.
		"acm:DescribeCertificate",
		"acm:ListCertificates",
		"application-autoscaling:Describe*",
		// Not DescribeLaunchConfigurations: it returns user data.
		"autoscaling:DescribeAutoScaling*",
		// Not Get*: it returns stored events and query results.
		"cloudtrail:DescribeTrails",
		"cloudtrail:LookupEvents",
		// Builds and projects.
		"codebuild:BatchGetB*",
		"codebuild:BatchGetP*",
		"codebuild:List*",
		// Not Get*: GetJobDetails returns credentials.
		"codepipeline:GetPipeline*",
		"codepipeline:List*",
		// No users and no clients in detail: personal data, client secrets.
		"cognito-idp:DescribeUserPool",
		"cognito-idp:ListUserPoolClients",
		"cognito-idp:ListUserPools",
		// Not Get*: it returns login tokens and links to image layers.
		"ecr:Describe*",
		"eks:Describe*",
		"eks:List*",
		"elasticache:Describe*",
		"elasticloadbalancing:Describe*",
		// Streams, but no records.
		"kinesis:Describe*",
		"kinesis:List*",
		// Keys and who may use them, but no Decrypt.
		"kms:DescribeKey",
		"kms:GetKeyPolicy",
		"kms:List*",
		"route53:Get*",
		"route53:List*",
		"scheduler:Get*",
		"scheduler:List*",
		// Names and rotation, but no values.
		"secretsmanager:DescribeSecret",
		"secretsmanager:ListSecrets",
		// Not Get*: it returns the values of parameters.
		"ssm:Describe*",
		"tag:Get*",
		// Not Get* and List*: they return API keys.
		"wafv2:GetWebACL*",
		"wafv2:ListWebACLs",
		"xray:BatchGetTraces",
		"xray:Get*",
	}
}
