package iam

import (
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// ServiceResourceMap defines valid actions for resource types within a service
type ServiceResourceMap struct {
	// Maps resource type to regex pattern for ARN matching
	ResourcePatterns map[string]*regexp.Regexp
	// Maps actions to valid resource types
	ActionResourceMap map[string][]string
}

// IsValidActionForResource checks if an action is valid for a given resource ARN
func IsValidActionForResource(action, resource string) bool {

	// Parse service and action name
	parts := strings.Split(action, ":")
	if len(parts) != 2 {
		slog.Debug("Invalid action format", slog.String("action", action))
		return false
	}
	service := strings.ToLower(parts[0])
	actionName := strings.ToLower(parts[1])

	// Get service map
	// assume true if we don't have a map for the service
	serviceMap, exists := serviceResourceMaps[service]
	if !exists {
		slog.Debug("Service not found in serviceResourceMaps, assuming valid", slog.String("service", service))
		return true
	}

	// Get valid resource types for action
	validResourceTypes, exists := serviceMap.ActionResourceMap[actionName]
	if !exists {
		slog.Debug("Action not found in service map", slog.String("action", actionName), slog.String("service", service))
		return false
	}

	// Check each valid resource type
	for _, resourceType := range validResourceTypes {
		// Get pattern for resource type
		pattern, exists := serviceMap.ResourcePatterns[resourceType]
		if !exists {
			slog.Debug("Pattern not found for resource type", slog.String("resourceType", resourceType))
			continue
		}

		// Check if resource ARN matches pattern
		if pattern.MatchString(resource) {
			return true
		}
	}

	return false
}

func GetResourcePatternsFromAction(action Action) []*regexp.Regexp {
	patterns := []*regexp.Regexp{}
	service := action.Service()
	act := strings.ToLower(strings.Split(string(action), ":")[1])

	serviceMap, exists := serviceResourceMaps[service]
	if exists {
		for _, resourceType := range serviceMap.ActionResourceMap[act] {
			if serviceMap.ResourcePatterns[resourceType] != nil {
				patterns = append(patterns, serviceMap.ResourcePatterns[resourceType])
			}
		}
		slog.Debug("Resource patterns", slog.String("action", string(action)), slog.String("patterns", fmt.Sprintf("%v", patterns)))
		return patterns

	} else {
		slog.Debug("Service not found in serviceResourceMaps", "service", service)
	}

	return []*regexp.Regexp{regexp.MustCompile(fmt.Sprintf("arn:aws[a-z-]*:%s:*:*:*", service))}

}

// serviceResourceMaps contains the mappings for each AWS service
var serviceResourceMaps = map[string]ServiceResourceMap{
	"iam": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"user":               regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:user/.*`),
			"group":              regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:group/.*`),
			"role":               regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/.*`),
			"policy":             regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}|aws):policy/.*`),
			"custom-policy":      regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}):policy/.*`),
			"instance-profile":   regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:instance-profile/.*`),
			"mfa":                regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:mfa/.*`),
			"oidc-provider":      regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:oidc-provider/.*`),
			"saml-provider":      regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:saml-provider/.*`),
			"server-certificate": regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:server-certificate/.*`),
			"service":            regexp.MustCompile(`^arn:aws[a-z-]*:iam:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"addclientidtoopenidconnectprovider":      {"oidc-provider"},
			"addroletoinstanceprofile":                {"instance-profile"},
			"addusertogroup":                          {"group", "service"},
			"attachgrouppolicy":                       {"group", "service"},
			"attachrolepolicy":                        {"role"},
			"attachuserpolicy":                        {"user"},
			"changepassword":                          {"user"},
			"createaccesskey":                         {"user"},
			"creategroup":                             {"group"},
			"createinstanceprofile":                   {"instance-profile"},
			"createloginprofile":                      {"user"},
			"createopenidconnectprovider":             {"oidc-provider"},
			"createpolicy":                            {"policy"},
			"createpolicyversion":                     {"custom-policy"},
			"createrole":                              {"role"},
			"createsamlprovider":                      {"saml-provider"},
			"createservicelinkedrole":                 {"role"},
			"createservicespecificcredential":         {"user"},
			"createuser":                              {"user"},
			"createvirtualmfadevice":                  {"mfa"},
			"deactivatemfadevice":                     {"user"},
			"deleteaccesskey":                         {"user"},
			"deletegroup":                             {"group"},
			"deletegrouppolicy":                       {"group"},
			"deleteinstanceprofile":                   {"instance-profile"},
			"deleteloginprofile":                      {"user"},
			"deleteopenidconnectprovider":             {"oidc-provider"},
			"deletepolicy":                            {"policy"},
			"deletepolicyversion":                     {"policy"},
			"deleterole":                              {"role"},
			"deleterolepermissionsboundary":           {"role"},
			"deleterolepolicy":                        {"role"},
			"deletesamlprovider":                      {"saml-provider"},
			"deletesshpublickey":                      {"user"},
			"deleteservercertificate":                 {"server-certificate"},
			"deleteservicelinkedrole":                 {"role"},
			"deleteservicespecificcredential":         {"user"},
			"deletesigningcertificate":                {"user"},
			"deleteuser":                              {"user"},
			"deleteuserpermissionsboundary":           {"user"},
			"deleteuserpolicy":                        {"user"},
			"deletevirtualmfadevice":                  {"mfa"},
			"detachgrouppolicy":                       {"group"},
			"detachrolepolicy":                        {"role"},
			"detachuserpolicy":                        {"user"},
			"enablemfadevice":                         {"user"},
			"generateservicelastaccesseddetails":      {"group", "role", "user", "policy"},
			"getaccesskeylastused":                    {"user"},
			"getgroup":                                {"group"},
			"getgrouppolicy":                          {"group"},
			"getinstanceprofile":                      {"instance-profile"},
			"getloginprofile":                         {"user"},
			"getmfadevice":                            {"user"},
			"getopenidconnectprovider":                {"oidc-provider"},
			"getpolicy":                               {"policy"},
			"getpolicyversion":                        {"policy"},
			"getrole":                                 {"role"},
			"getrolepolicy":                           {"role"},
			"getsamlprovider":                         {"saml-provider"},
			"getsshpublickey":                         {"user"},
			"getservercertificate":                    {"server-certificate"},
			"getservicelinkedroledeletionstatus":      {"role"},
			"getuser":                                 {"user"},
			"getuserpolicy":                           {"user"},
			"listaccesskeys":                          {"user"},
			"listattachedgrouppolicies":               {"group"},
			"listattachedrolepolicies":                {"role"},
			"listattachuserpolicies":                  {"user"},
			"listgrouppolicies":                       {"group"},
			"listgroupsforuser":                       {"user"},
			"listinstanceprofiletags":                 {"instance-profile"},
			"listinstanceprofilesforrole":             {"role"},
			"listmfadevicetags":                       {"mfa"},
			"listmfadevices":                          {"user"},
			"listopenidconnectprovidertags":           {"oidc-provider"},
			"listpolicytags":                          {"policy"},
			"listpolicyversions":                      {"policy"},
			"listrolepolicies":                        {"role"},
			"listroletags":                            {"role"},
			"listsamlprovidertags":                    {"saml-provider"},
			"listsshpublickeys":                       {"user"},
			"listservercertificatetags":               {"server-certificate"},
			"listservicespecificcredentials":          {"user"},
			"listsigningcertificates":                 {"user"},
			"listuserpolicies":                        {"user"},
			"listusertags":                            {"user"},
			"passrole":                                {"role"},
			"putgrouppolicy":                          {"group", "service"},
			"putrolepermissionsboundary":              {"role"},
			"putrolepolicy":                           {"role"},
			"putuserpermissionsboundary":              {"user"},
			"putuserpolicy":                           {"user"},
			"removeclientidfromopenidconnectprovider": {"oidc-provider"},
			"removerolefrominstanceprofile":           {"instance-profile"},
			"removeuserfromgroup":                     {"group"},
			"resetservicespecificcredential":          {"user"},
			"resyncmfadevice":                         {"user"},
			"setdefaultpolicyversion":                 {"policy"},
			"taginstanceprofile":                      {"instance-profile"},
			"tagmfadevice":                            {"mfa"},
			"tagopenidconnectprovider":                {"oidc-provider"},
			"tagpolicy":                               {"policy"},
			"tagrole":                                 {"role"},
			"tagsamlprovider":                         {"saml-provider"},
			"tagservercertificate":                    {"server-certificate"},
			"taguser":                                 {"user"},
			"untaginstanceprofile":                    {"instance-profile"},
			"untagmfadevice":                          {"mfa"},
			"untagopenidconnectprovider":              {"oidc-provider"},
			"untagpolicy":                             {"policy"},
			"untagrole":                               {"role"},
			"untagsamlprovider":                       {"saml-provider"},
			"untagservercertificate":                  {"server-certificate"},
			"untaguser":                               {"user"},
			"updateaccesskey":                         {"user"},
			"updateassumerolepolicy":                  {"role"},
			"updategroup":                             {"group"},
			"updateloginprofile":                      {"user"},
			"updateopenidconnectproviderthumbprint":   {"oidc-provider"},
			"updaterole":                              {"role"},
			"updateroledescription":                   {"role"},
			"updatesamlprovider":                      {"saml-provider"},
			"updatesshpublickey":                      {"user"},
			"updateservercertificate":                 {"server-certificate"},
			"updateservicespecificcredential":         {"user"},
			"updatesigningcertificate":                {"user"},
			"updateuser":                              {"user"},
			"uploadsshpublickey":                      {"user"},
			"uploadservercertificate":                 {"server-certificate"},
			"uploadsigningcertificate":                {"user"},
		},
	},
	"ec2": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":         regexp.MustCompile(`^arn:aws[a-z-]*:ec2:\*:\*:\*$`),
			"instance":        regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z-0-9]+:\d{12}:instance/.*`),
			"volume":          regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z-0-9]+:\d{12}:volume/.*`),
			"snapshot":        regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z-0-9]+:\d{12}:snapshot/.*`),
			"image":           regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z-0-9]+:\d{12}:image/.*`),
			"launch-template": regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z-0-9]+:\d{12}:launch-template/.*`),
		},
		ActionResourceMap: map[string][]string{
			"runinstances":                         {"service"},
			"requestspotinstances":                 {"service"},
			"createlaunchtemplate":                 {"service"},
			"createlaunchtemplateversion":          {"service", "launch-template"},
			"modifylaunchtemplate":                 {"service", "launch-template"},
			"modifyinstanceattribute":              {"instance", "service"},
			"stopinstances":                        {"instance", "service"},
			"startinstances":                       {"instance", "service"},
			"replaceiaminstanceprofileassociation": {"instance"},
		},
	},
	"cloudformation": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":  regexp.MustCompile(`^arn:aws[a-z-]*:cloudformation:\*:\*:\*$`),
			"stack":    regexp.MustCompile(`^arn:aws[a-z-]*:cloudformation:[a-z-0-9]+:\d{12}:stack/.*`),
			"stackset": regexp.MustCompile(`^arn:aws[a-z-]*:cloudformation:[a-z-0-9]+:\d{12}:stackset/.*`),
		},
		ActionResourceMap: map[string][]string{
			"createstack":          {"service"},
			"updatestack":          {"stack", "service"},
			"setstackpolicy":       {"stack"},
			"createchangeset":      {"stack", "service"},
			"executechangeset":     {"stack", "service"},
			"createstackset":       {"stackset", "service"},
			"createstackinstances": {"stackset", "service"},
			"updatestackset":       {"stackset", "service"},
		},
	},
	"datapipeline": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":  regexp.MustCompile(`^arn:aws[a-z-]*:datapipeline:\*:\*:\*$`),
			"pipeline": regexp.MustCompile(`^arn:aws[a-z-]*:datapipeline:[a-z0-9-]+:\d{12}:pipeline/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createpipeline":        {"pipeline", "service"},
			"putpipelinedefinition": {"pipeline", "service"},
			"activatepipeline":      {"pipeline", "service"},
		},
	},
	"sts": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"role":   regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/.*`),
			"policy": regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}|aws):policy/.*`),
		},
		ActionResourceMap: map[string][]string{
			"assumerole": {"role"},
			// TODO: populate resources with federated users
			//"getfederationtoken": {"federated-user"},
		},
	},
	"lambda": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"function":    regexp.MustCompile(`^arn:aws[a-z-]*:lambda:[a-z-0-9]+:\d{12}:function:.*$`),
			"layer":       regexp.MustCompile(`^arn:aws[a-z-]*:lambda:[a-z-0-9]+:\d{12}:layer:.*$`),
			"eventconfig": regexp.MustCompile(`^arn:aws[a-z-]*:lambda:[a-z-0-9]+:\d{12}:event-source-mapping:.*$`),
			"service":     regexp.MustCompile(`^arn:aws[a-z-]*:lambda:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"addlayerversionpermission":          {"layer"},
			"addpermission":                      {"function"},
			"createalias":                        {"function"},
			"createcodesigningconfig":            {"function"},
			"createeventsourcemapping":           {"function", "eventconfig"},
			"createfunction":                     {"service"},
			"deletealias":                        {"function"},
			"deletecodesigningconfig":            {"function"},
			"deleteeventsourcemapping":           {"eventconfig"},
			"deletefunction":                     {"function"},
			"deletefunctionconcurrency":          {"function"},
			"deletefunctioneventinvokeconfig":    {"function"},
			"deletelayerversion":                 {"layer"},
			"deleteprovisionedconcurrencyconfig": {"function"},
			"enablereplication":                  {"function"},
			"getaccountsettings":                 {"function"},
			"getalias":                           {"function"},
			"getcodesigningconfig":               {"function"},
			"geteventsourcemapping":              {"eventconfig"},
			"getfunction":                        {"function"},
			"getfunctioncodesigningconfig":       {"function"},
			"getfunctionconcurrency":             {"function"},
			"getfunctionconfiguration":           {"function"},
			"getfunctioneventinvokeconfig":       {"function"},
			"getlayerversion":                    {"layer"},
			"getlayerversionpolicy":              {"layer"},
			"getpolicy":                          {"function"},
			"getprovisionedconcurrencyconfig":    {"function"},
			"invokefunction":                     {"function", "service"},
			"invokefunctionurl":                  {"function"},
			"invokeasync":                        {"function"},
			"listaliases":                        {"function"},
			"listcodesigningconfigs":             {"function"},
			"listeventsourcemappings":            {"function", "eventconfig"},
			"listfunctioneventinvokeconfigs":     {"function"},
			"listfunctions":                      {"function"},
			"listlayerversions":                  {"layer"},
			"listlayers":                         {"layer"},
			"listprovisionedconcurrencyconfigs":  {"function"},
			"listtags":                           {"function", "layer", "eventconfig"},
			"listversionsbyfunction":             {"function"},
			"publishlayerversion":                {"layer"},
			"publishversion":                     {"function"},
			"putfunctionconcurrency":             {"function"},
			"putfunctioneventinvokeconfig":       {"function"},
			"putprovisionedconcurrencyconfig":    {"function"},
			"removelayerversionpermission":       {"layer"},
			"removepermission":                   {"function"},
			"tagresource":                        {"function", "layer", "eventconfig"},
			"untagresource":                      {"function", "layer", "eventconfig"},
			"updatealias":                        {"function"},
			"updatecodesigningconfig":            {"function"},
			"updateeventsourcemapping":           {"eventconfig"},
			"updatefunctioncode":                 {"function"},
			"updatefunctionconfiguration":        {"function"},
			"updatefunctioneventinvokeconfig":    {"function"},
		},
	},
	"ecs": {
		ResourcePatterns: map[string]*regexp.Regexp{
			// Synthetic service resource created by analyzer_state for ecs.amazonaws.com
			"service":        regexp.MustCompile(`^arn:aws[a-z-]*:ecs:\*:\*:\*$`),
			"cluster":        regexp.MustCompile(`^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:cluster/.*$`),
			"task":           regexp.MustCompile(`^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:task/.*$`),
			"task-def":       regexp.MustCompile(`^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:task-definition/.*$`),
			"container-inst": regexp.MustCompile(`^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:container-instance/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"runtask":                {"cluster", "task-def", "service"},
			"registertaskdefinition": {"service"},
			"starttask":              {"cluster", "task-def", "service"},
			"createservice":          {"cluster", "service"},
			"updateservice":          {"service"},
			"executecommand":         {"task", "cluster", "service"},
		},
	},
	"ssm": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"instance":         regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z0-9-]+:\d{12}:instance/.*$`),
			"managed-instance": regexp.MustCompile(`^arn:aws[a-z-]*:ssm:[a-z0-9-]+:\d{12}:managed-instance/.*$`),
			"document":         regexp.MustCompile(`^arn:aws[a-z-]*:ssm:[a-z0-9-]+:(\d{12}|aws):document/.*$`),
			"automation":       regexp.MustCompile(`^arn:aws[a-z-]*:ssm:[a-z0-9-]+:\d{12}:automation-definition/.*$`),
			"service":          regexp.MustCompile(`^arn:aws[a-z-]*:ssm:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"sendcommand":              {"instance", "managed-instance", "document", "service"},
			"startsession":             {"instance", "managed-instance", "service"},
			"resumesession":            {"instance", "managed-instance"},
			"createdocument":           {"service", "document"},
			"createassociation":        {"instance", "managed-instance", "document", "service"},
			"startautomationexecution": {"automation", "document", "service"},
		},
	},
	"glue": {
		ResourcePatterns: map[string]*regexp.Regexp{
			// Synthetic service resource created by analyzer_state for glue.amazonaws.com
			"service":     regexp.MustCompile(`^arn:aws[a-z-]*:glue:\*:\*:\*$`),
			"devEndpoint": regexp.MustCompile(`^arn:aws[a-z-]*:glue:[a-z0-9-]+:\d{12}:devEndpoint/.*$`),
			"job":         regexp.MustCompile(`^arn:aws[a-z-]*:glue:[a-z0-9-]+:\d{12}:job/.*$`),
			"session":     regexp.MustCompile(`^arn:aws[a-z-]*:glue:[a-z0-9-]+:\d{12}:session/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createdevendpoint": {"service"},
			"updatedevendpoint": {"devEndpoint", "service"},
			"createjob":         {"service"},
			"updatejob":         {"job", "service"},
			"createsession":     {"service"},
			"createtrigger":     {"service"},
			"startjobrun":       {"job", "service"},
			"runstatement":      {"session", "service"},
		},
	},
	"codebuild": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"project": regexp.MustCompile(`^arn:aws[a-z-]*:codebuild:[a-z0-9-]+:\d{12}:project/.*$`),
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:codebuild:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"createproject":   {"service"},
			"startbuild":      {"project", "service"},
			"startbuildbatch": {"project", "service"},
			"updateproject":   {"project", "service"},
		},
	},
	"sagemaker": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"notebook-instance":                  regexp.MustCompile(`^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:notebook-instance/.*$`),
			"notebook-instance-lifecycle-config": regexp.MustCompile(`^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:notebook-instance-lifecycle-config/.*$`),
			"training-job":                       regexp.MustCompile(`^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:training-job/.*$`),
			"processing-job":                     regexp.MustCompile(`^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:processing-job/.*$`),
			"service":                            regexp.MustCompile(`^arn:aws[a-z-]*:sagemaker:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"createnotebookinstance":                {"service"},
			"createnotebookinstancelifecycleconfig": {"notebook-instance-lifecycle-config", "service"},
			"createpresignednotebookinstanceurl":    {"notebook-instance", "service"},
			"createtrainingjob":                     {"service"},
			"createprocessingjob":                   {"service"},
			"createhyperparametertuningjob":         {"service"},
			"updatenotebookinstance":                {"notebook-instance", "service"},
			"updatenotebookinstancelifecycleconfig": {"notebook-instance-lifecycle-config", "service"},
		},
	},
	"autoscaling": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"autoScalingGroup":    regexp.MustCompile(`^arn:aws[a-z-]*:autoscaling:[a-z0-9-]+:\d{12}:autoScalingGroup:.*$`),
			"launchTemplate":      regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z0-9-]+:\d{12}:launch-template/.*$`),
			"launchConfiguration": regexp.MustCompile(`^arn:aws[a-z-]*:autoscaling:[a-z0-9-]+:\d{12}:launchConfiguration:.*$`),
			"service":             regexp.MustCompile(`^arn:aws[a-z-]*:autoscaling:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"createautoscalinggroup":    {"service", "launchTemplate"},
			"createlaunchconfiguration": {"service"},
		},
	},
	"amplify": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:amplify:\*:\*:\*$`),
			"app":     regexp.MustCompile(`^arn:aws[a-z-]*:amplify:[a-z0-9-]+:\d{12}:apps/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createapp":    {"service"},
			"createbranch": {"app", "service"},
			"startjob":     {"app", "service"},
		},
	},
	"apprunner": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":          regexp.MustCompile(`^arn:aws[a-z-]*:apprunner:\*:\*:\*$`),
			"service-concrete": regexp.MustCompile(`^arn:aws[a-z-]*:apprunner:[a-z0-9-]+:\d{12}:service/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createservice": {"service", "service-concrete"},
			"updateservice": {"service", "service-concrete"},
		},
	},
	"batch": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":        regexp.MustCompile(`^arn:aws[a-z-]*:batch:\*:\*:\*$`),
			"job-definition": regexp.MustCompile(`^arn:aws[a-z-]*:batch:[a-z0-9-]+:\d{12}:job-definition/.*$`),
			"job-queue":      regexp.MustCompile(`^arn:aws[a-z-]*:batch:[a-z0-9-]+:\d{12}:job-queue/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"registerjobdefinition": {"service"},
			"submitjob":             {"service"},
		},
	},
	"braket": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:braket:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"createjob": {"service"},
		},
	},
	"cognito-identity": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":       regexp.MustCompile(`^arn:aws[a-z-]*:cognito-identity:\*:\*:\*$`),
			"identity-pool": regexp.MustCompile(`^arn:aws[a-z-]*:cognito-identity:[a-z0-9-]+:\d{12}:identitypool/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"setidentitypoolroles": {"identity-pool", "service"},
			// GetId / GetCredentialsForIdentity are pool-scoped data-plane calls; map them to
			// the identity-pool and service stub so the evaluator resolves them against the
			// always-present cognito-identity service stub and emits the COGNITO-IDENTITY_GETID /
			// _GETCREDENTIALSFORIDENTITY edges that cognito_set_identity_pool_roles.yaml requires.
			"getid":                     {"identity-pool", "service"},
			"getcredentialsforidentity": {"identity-pool", "service"},
		},
	},
	"codedeploy": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":          regexp.MustCompile(`^arn:aws[a-z-]*:codedeploy:\*:\*:\*$`),
			"deployment-group": regexp.MustCompile(`^arn:aws[a-z-]*:codedeploy:[a-z0-9-]+:\d{12}:deploymentgroup:.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createdeployment": {"deployment-group", "service"},
		},
	},
	"ec2-instance-connect": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":  regexp.MustCompile(`^arn:aws[a-z-]*:ec2-instance-connect:\*:\*:\*$`),
			"instance": regexp.MustCompile(`^arn:aws[a-z-]*:ec2:[a-z0-9-]+:\d{12}:instance/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"sendsshpublickey": {"instance", "service"},
		},
	},
	"elasticmapreduce": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:elasticmapreduce:\*:\*:\*$`),
			"cluster": regexp.MustCompile(`^arn:aws[a-z-]*:elasticmapreduce:[a-z0-9-]+:\d{12}:cluster/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"runjobflow": {"cluster", "service"},
		},
	},
	"gamelift": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:gamelift:\*:\*:\*$`),
			"fleet":   regexp.MustCompile(`^arn:aws[a-z-]*:gamelift:[a-z0-9-]+::fleet/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createbuild": {"service"},
			"createfleet": {"fleet", "service"},
		},
	},
	"imagebuilder": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":                      regexp.MustCompile(`^arn:aws[a-z-]*:imagebuilder:\*:\*:\*$`),
			"infrastructure-configuration": regexp.MustCompile(`^arn:aws[a-z-]*:imagebuilder:[a-z0-9-]+:\d{12}:infrastructure-configuration/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createcomponent":                   {"service"},
			"createimagerecipe":                 {"service"},
			"createinfrastructureconfiguration": {"infrastructure-configuration", "service"},
			"createimage":                       {"service"},
		},
	},
	"kinesisanalytics": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":     regexp.MustCompile(`^arn:aws[a-z-]*:kinesisanalytics:\*:\*:\*$`),
			"application": regexp.MustCompile(`^arn:aws[a-z-]*:kinesisanalytics:[a-z0-9-]+:\d{12}:application/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createapplication": {"application", "service"},
			"startapplication":  {"application", "service"},
		},
	},
	"omics": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":  regexp.MustCompile(`^arn:aws[a-z-]*:omics:\*:\*:\*$`),
			"workflow": regexp.MustCompile(`^arn:aws[a-z-]*:omics:[a-z0-9-]+:\d{12}:workflow/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createworkflow": {"workflow", "service"},
			"startrun":       {"workflow", "service"},
		},
	},
	"scheduler": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":  regexp.MustCompile(`^arn:aws[a-z-]*:scheduler:\*:\*:\*$`),
			"schedule": regexp.MustCompile(`^arn:aws[a-z-]*:scheduler:[a-z0-9-]+:\d{12}:schedule/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createschedule": {"schedule", "service"},
		},
	},
	"emr-serverless": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":     regexp.MustCompile(`^arn:aws[a-z-]*:emr-serverless:\*:\*:\*$`),
			"application": regexp.MustCompile(`^arn:aws[a-z-]*:emr-serverless:[a-z0-9-]+:\d{12}:/applications/.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createapplication": {"service"},
			"startjobrun":       {"application", "service"},
		},
	},
	"bedrock-agentcore": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service": regexp.MustCompile(`^arn:aws[a-z-]*:bedrock-agentcore:\*:\*:\*$`),
		},
		ActionResourceMap: map[string][]string{
			"createcodeinterpreter":       {"service"},
			"invokecodeinterpreter":       {"service"},
			"invokesession":               {"service"},
			"startcodeinterpretersession": {"service"},
		},
	},
	"states": {
		ResourcePatterns: map[string]*regexp.Regexp{
			"service":       regexp.MustCompile(`^arn:aws[a-z-]*:states:\*:\*:\*$`),
			"state-machine": regexp.MustCompile(`^arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:stateMachine:.*$`),
		},
		ActionResourceMap: map[string][]string{
			"createstatemachine": {"state-machine", "service"},
			"updatestatemachine": {"state-machine", "service"},
			"startexecution":     {"state-machine", "service"},
		},
	},
}
