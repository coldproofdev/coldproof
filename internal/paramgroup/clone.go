package paramgroup

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
)

const maxParamsPerModifyCall = 20

// API is the RDS surface required to clone and translate parameter groups across major versions.
type API interface {
	DescribeDBParameters(ctx context.Context, params *rds.DescribeDBParametersInput, optFns ...func(*rds.Options)) (*rds.DescribeDBParametersOutput, error)
	CreateDBParameterGroup(ctx context.Context, params *rds.CreateDBParameterGroupInput, optFns ...func(*rds.Options)) (*rds.CreateDBParameterGroupOutput, error)
	ModifyDBParameterGroup(ctx context.Context, params *rds.ModifyDBParameterGroupInput, optFns ...func(*rds.Options)) (*rds.ModifyDBParameterGroupOutput, error)
}

type ClonePairResult struct {
	SourceCloneName   string   `json:"source_clone_name"`
	TargetCloneName   string   `json:"target_clone_name"`
	CopiedParameters  []string `json:"copied_parameters"`
	DroppedParameters []string `json:"dropped_parameters"` // User-set params in source PG that no longer exist in target family
}

// CloneForUpgrade creates coldproof-reh-<runUUID>-src (in sourceFamily, e.g. "postgres14")
// and coldproof-reh-<runUUID>-dst (in targetFamily, e.g. "postgres17"), copying all user-modified
// parameters from sourceGroupName and recording deprecated/removed GUCs in DroppedParameters.
func CloneForUpgrade(
	ctx context.Context,
	client API,
	runUUID string,
	sourceGroupName string,
	sourceFamily string,
	targetFamily string,
	tags []rdstypes.Tag,
) (*ClonePairResult, error) {
	if sourceGroupName == "" || sourceFamily == "" || targetFamily == "" {
		return nil, fmt.Errorf("sourceGroupName, sourceFamily, and targetFamily are required")
	}

	srcClone := fmt.Sprintf("coldproof-reh-%s-src", runUUID)
	dstClone := fmt.Sprintf("coldproof-reh-%s-dst", runUUID)

	// 1. Read user-modified parameters from the production DBParameterGroup.
	userParams, err := listParameters(ctx, client, sourceGroupName, "user")
	if err != nil {
		return nil, fmt.Errorf("read user parameters from %s: %w", sourceGroupName, err)
	}

	// 2. Create source-version parameter group clone.
	if _, err := client.CreateDBParameterGroup(ctx, &rds.CreateDBParameterGroupInput{
		DBParameterGroupName:   aws.String(srcClone),
		DBParameterGroupFamily: aws.String(sourceFamily),
		Description:            aws.String(fmt.Sprintf("Coldproof source parameter clone of %s (%s)", sourceGroupName, runUUID)),
		Tags:                   tags,
	}); err != nil {
		return nil, fmt.Errorf("create source parameter group %s: %w", srcClone, err)
	}

	// 3. Create target-version parameter group clone.
	if _, err := client.CreateDBParameterGroup(ctx, &rds.CreateDBParameterGroupInput{
		DBParameterGroupName:   aws.String(dstClone),
		DBParameterGroupFamily: aws.String(targetFamily),
		Description:            aws.String(fmt.Sprintf("Coldproof target parameter clone of %s (%s)", sourceGroupName, runUUID)),
		Tags:                   tags,
	}); err != nil {
		return nil, fmt.Errorf("create target parameter group %s: %w", dstClone, err)
	}

	// 4. Inspect valid modifiable parameter definitions in targetFamily so removed GUCs are flagged cleanly.
	targetCatalog, err := listParameters(ctx, client, dstClone, "")
	if err != nil {
		return nil, fmt.Errorf("inspect target family parameters on %s: %w", dstClone, err)
	}
	targetDefs := make(map[string]rdstypes.Parameter, len(targetCatalog))
	for _, p := range targetCatalog {
		if name := aws.ToString(p.ParameterName); name != "" {
			targetDefs[name] = p
		}
	}

	var srcUpdates []rdstypes.Parameter
	var dstUpdates []rdstypes.Parameter
	var copiedNames []string
	var dropped []string

	for _, up := range userParams {
		name := aws.ToString(up.ParameterName)
		val := aws.ToString(up.ParameterValue)
		if name == "" || !aws.ToBool(up.IsModifiable) {
			continue
		}

		srcUpdates = append(srcUpdates, rdstypes.Parameter{
			ParameterName:  aws.String(name),
			ParameterValue: aws.String(val),
			ApplyMethod:    applyMethodFor(up),
		})

		tDef, exists := targetDefs[name]
		if !exists || !aws.ToBool(tDef.IsModifiable) {
			dropped = append(dropped, fmt.Sprintf("%s=%s (unsupported or non-modifiable in %s)", name, val, targetFamily))
			continue
		}
		dstUpdates = append(dstUpdates, rdstypes.Parameter{
			ParameterName:  aws.String(name),
			ParameterValue: aws.String(val),
			ApplyMethod:    applyMethodFor(tDef),
		})
		copiedNames = append(copiedNames, name)
	}

	if err := applyBatchedParameters(ctx, client, srcClone, srcUpdates); err != nil {
		return nil, fmt.Errorf("apply parameters to %s: %w", srcClone, err)
	}
	if err := applyBatchedParameters(ctx, client, dstClone, dstUpdates); err != nil {
		return nil, fmt.Errorf("apply parameters to %s: %w", dstClone, err)
	}

	sort.Strings(copiedNames)
	sort.Strings(dropped)

	return &ClonePairResult{
		SourceCloneName:   srcClone,
		TargetCloneName:   dstClone,
		CopiedParameters:  copiedNames,
		DroppedParameters: dropped,
	}, nil
}

func listParameters(ctx context.Context, client API, groupName string, sourceFilter string) ([]rdstypes.Parameter, error) {
	var all []rdstypes.Parameter
	var marker *string
	for {
		in := &rds.DescribeDBParametersInput{
			DBParameterGroupName: aws.String(groupName),
			Marker:               marker,
		}
		if sourceFilter != "" {
			in.Source = aws.String(sourceFilter)
		}
		out, err := client.DescribeDBParameters(ctx, in)
		if err != nil {
			return nil, err
		}
		all = append(all, out.Parameters...)
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		marker = out.Marker
	}
	return all, nil
}

// applyBatchedParameters respects RDS ModifyDBParameterGroup's 20-parameter-per-request maximum.
func applyBatchedParameters(ctx context.Context, client API, groupName string, params []rdstypes.Parameter) error {
	for start := 0; start < len(params); start += maxParamsPerModifyCall {
		end := start + maxParamsPerModifyCall
		if end > len(params) {
			end = len(params)
		}
		if _, err := client.ModifyDBParameterGroup(ctx, &rds.ModifyDBParameterGroupInput{
			DBParameterGroupName: aws.String(groupName),
			Parameters:           params[start:end],
		}); err != nil {
			return err
		}
	}
	return nil
}

func applyMethodFor(p rdstypes.Parameter) rdstypes.ApplyMethod {
	if strings.EqualFold(aws.ToString(p.ApplyType), "dynamic") {
		return rdstypes.ApplyMethodImmediate
	}
	return rdstypes.ApplyMethodPendingReboot
}
