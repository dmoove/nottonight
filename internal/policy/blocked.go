package policy

import "strings"

// The lists below are not complete (FR-12). They stop known paths; the limits
// that always hold are the human approval, the short lifetime and the role.
// All names are lower case, because IAM ignores the case of actions.

// The reasons are part of the error message that the agent receives.
const (
	reasonAccess   = "it manages access or the audit trail"
	reasonOpens    = "it can open access for others"
	reasonDeletes  = "it can delete data or backups"
	reasonIndirect = "it can run code or commands with other permissions"
	reasonSecret   = "it can return secrets"
)

// blockedServices lists services in which every action is rejected: identity,
// access, audit trail, and ways to get a shell.
var blockedServices = map[string]string{
	"account":              reasonAccess,
	"cloudtrail":           reasonAccess,
	"iam":                  reasonAccess,
	"identitystore":        reasonAccess,
	"organizations":        reasonAccess,
	"ram":                  reasonOpens,
	"sso":                  reasonAccess,
	"sso-directory":        reasonAccess,
	"sts":                  reasonAccess,
	"cloudshell":           reasonIndirect,
	"ec2-instance-connect": reasonIndirect,
	"ec2messages":          reasonIndirect,
	"ssmmessages":          reasonIndirect,
}

// Almost every write in these services is an indirect path or opens access.
// In readOnlyServices only actions with one of the readPrefixes are accepted.
var readOnlyServices = []string{"cloudformation", "codebuild", "eks"}
var readPrefixes = []string{"batchget", "describe", "get", "list"}

// deletePrefixes marks destructive actions by name, in every service.
var deletePrefixes = []string{"delete", "purge", "terminate"}

// Names that mean the same in every service.
var blockedNames = map[string]string{
	"addpermission":     reasonOpens,
	"putresourcepolicy": reasonOpens,
}

var blockedActions = map[string]string{
	// Destroys data indirectly: retention, expiry, versioning or keys.
	"backup:updaterecoverypointlifecycle": reasonDeletes,
	"dynamodb:batchwriteitem":             reasonDeletes,
	"dynamodb:partiqldelete":              reasonDeletes,
	"dynamodb:updatecontinuousbackups":    reasonDeletes,
	"dynamodb:updatetimetolive":           reasonDeletes,
	"ec2:deregisterimage":                 reasonDeletes,
	"kms:disablekey":                      reasonDeletes,
	"kms:schedulekeydeletion":             reasonDeletes,
	"logs:putretentionpolicy":             reasonDeletes,
	"s3:putbucketversioning":              reasonDeletes,
	"s3:putlifecycleconfiguration":        reasonDeletes,
	// Runs code under another role, or changes code that already has one.
	"ec2:associateiaminstanceprofile":          reasonIndirect,
	"ec2:modifyinstanceattribute":              reasonIndirect,
	"ec2:replaceiaminstanceprofileassociation": reasonIndirect,
	"ecs:createservice":                        reasonIndirect,
	"ecs:executecommand":                       reasonIndirect,
	"ecs:registertaskdefinition":               reasonIndirect,
	"ecs:runtask":                              reasonIndirect,
	"ecs:starttask":                            reasonIndirect,
	"ecs:updateservice":                        reasonIndirect,
	"events:puttargets":                        reasonIndirect,
	"glue:createdevendpoint":                   reasonIndirect,
	"glue:createjob":                           reasonIndirect,
	"glue:createsession":                       reasonIndirect,
	"glue:runstatement":                        reasonIndirect,
	"glue:updatedevendpoint":                   reasonIndirect,
	"glue:updatejob":                           reasonIndirect,
	"lambda:createeventsourcemapping":          reasonIndirect,
	"lambda:createfunction":                    reasonIndirect,
	"lambda:publishlayerversion":               reasonIndirect,
	"lambda:updateeventsourcemapping":          reasonIndirect,
	"lambda:updatefunctioncode":                reasonIndirect,
	"lambda:updatefunctionconfiguration":       reasonIndirect,
	"scheduler:createschedule":                 reasonIndirect,
	"scheduler:updateschedule":                 reasonIndirect,
	"ssm:createassociation":                    reasonIndirect,
	"ssm:createdocument":                       reasonIndirect,
	"ssm:registertaskwithmaintenancewindow":    reasonIndirect,
	"ssm:resumesession":                        reasonIndirect,
	"ssm:sendcommand":                          reasonIndirect,
	"ssm:startautomationexecution":             reasonIndirect,
	"ssm:startsession":                         reasonIndirect,
	"ssm:updateassociation":                    reasonIndirect,
	"ssm:updatedocument":                       reasonIndirect,
	"ssm:updatedocumentdefaultversion":         reasonIndirect,
	"states:createstatemachine":                reasonIndirect,
	"states:teststate":                         reasonIndirect,
	"states:updatestatemachine":                reasonIndirect,
	"states:updatestatemachinealias":           reasonIndirect,
	// Grants access to other principals, accounts or the public.
	"ec2:modifyimageattribute":             reasonOpens,
	"ec2:modifysnapshotattribute":          reasonOpens,
	"ecr:setrepositorypolicy":              reasonOpens,
	"events:putpermission":                 reasonOpens,
	"kms:creategrant":                      reasonOpens,
	"kms:putkeypolicy":                     reasonOpens,
	"lambda:addlayerversionpermission":     reasonOpens,
	"lambda:createfunctionurlconfig":       reasonOpens,
	"lambda:updatefunctionurlconfig":       reasonOpens,
	"rds:modifydbclustersnapshotattribute": reasonOpens,
	"rds:modifydbsnapshotattribute":        reasonOpens,
	"s3:putaccesspointpolicy":              reasonOpens,
	"s3:putaccountpublicaccessblock":       reasonOpens,
	"s3:putbucketacl":                      reasonOpens,
	"s3:putbucketpolicy":                   reasonOpens,
	"s3:putbucketpublicaccessblock":        reasonOpens,
	"s3:putobjectacl":                      reasonOpens,
	"s3:putreplicationconfiguration":       reasonOpens,
	"sns:settopicattributes":               reasonOpens,
	"sqs:setqueueattributes":               reasonOpens,
	// Returns secrets or credentials, although the name suggests a read.
	"cloudwatch:getspacecredentials":        reasonSecret,
	"codepipeline:getjobdetails":            reasonSecret,
	"cognito-idp:describeuserpoolclient":    reasonSecret,
	"cognito-idp:listuserpoolclientsecrets": reasonSecret,
	"ec2:getpassworddata":                   reasonSecret,
	"redshift:getclustercredentials":        reasonSecret,
	"secretsmanager:batchgetsecretvalue":    reasonSecret,
	"secretsmanager:getsecretvalue":         reasonSecret,
	"ssm:getparameter":                      reasonSecret,
	"ssm:getparameterhistory":               reasonSecret,
	"ssm:getparameters":                     reasonSecret,
	"ssm:getparametersbypath":               reasonSecret,
}

// blockedReason returns why an action is blocked, or "" if it is not.
func blockedReason(service, name string) string {
	service, name = strings.ToLower(service), strings.ToLower(name)
	if reason := blockedServices[service]; reason != "" {
		return reason
	}
	if reason := blockedNames[name]; reason != "" {
		return reason
	}
	if hasAnyPrefix(name, deletePrefixes) {
		return reasonDeletes
	}
	for _, readOnly := range readOnlyServices {
		if service == readOnly && !hasAnyPrefix(name, readPrefixes) {
			return reasonIndirect
		}
	}
	return blockedActions[service+":"+name]
}

// hasAnyPrefix reports whether name starts with one of the prefixes.
func hasAnyPrefix(name string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
