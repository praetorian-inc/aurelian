package extraction

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	smithy "github.com/aws/smithy-go"
	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
)

// extractContext holds per-resource AWS config and extraction settings.
type extractContext struct {
	Context     context.Context
	AWSConfig   aws.Config
	Config      Config
	Concurrency int
}

// tolerate reports whether err is a permanent skip (a denial or a missing
// resource) and, if so, records it in the configured skip report. service and
// operation label the record when err carries no AWS operation.
func (c extractContext) tolerate(r output.AWSResource, service, operation string, err error) bool {
	if err == nil || !enumeration.IsPermanentSkip(err) {
		return false
	}
	if c.Config.Skipped != nil {
		var opErr *smithy.OperationError
		if errors.As(err, &opErr) {
			service, operation = opErr.ServiceID, opErr.OperationName
		}
		if op := enumeration.ClassifySkippable(err, service, operation, r.Region); op != nil {
			c.Config.Skipped.Record(*op)
		}
	}
	return true
}

// extractorFunc is the signature for per-resource extraction functions.
type extractorFunc func(ctx extractContext, r output.AWSResource, out *pipeline.P[output.ScanInput]) error

type registeredExtractor struct {
	Name string
	Fn   extractorFunc
}

var extractorsByType = map[string][]registeredExtractor{}

func mustRegister(resourceType, name string, fn extractorFunc) {
	if resourceType == "" {
		panic("resourceType cannot be empty")
	}
	if name == "" {
		panic("name cannot be empty")
	}
	if fn == nil {
		panic("extractor function cannot be nil")
	}

	existing := extractorsByType[resourceType]
	for _, item := range existing {
		if item.Name == name {
			panic("extractor already registered: " + resourceType + "/" + name)
		}
	}
	extractorsByType[resourceType] = append(existing, registeredExtractor{Name: name, Fn: fn})
}

func getExtractors(resourceType string) []registeredExtractor {
	return extractorsByType[resourceType]
}
