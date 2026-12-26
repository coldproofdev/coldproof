package paramgroup

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
)

type fakeParamAPI struct {
	sourceUserParams []rdstypes.Parameter
	targetCatalog    []rdstypes.Parameter
	created          []string
	modifyCalls      map[string][][]rdstypes.Parameter
}

func (f *fakeParamAPI) DescribeDBParameters(_ context.Context, in *rds.DescribeDBParametersInput, _ ...func(*rds.Options)) (*rds.DescribeDBParametersOutput, error) {
	if aws.ToString(in.Source) == "user" {
		return &rds.DescribeDBParametersOutput{Parameters: f.sourceUserParams}, nil
	}
	return &rds.DescribeDBParametersOutput{Parameters: f.targetCatalog}, nil
}

func (f *fakeParamAPI) CreateDBParameterGroup(_ context.Context, in *rds.CreateDBParameterGroupInput, _ ...func(*rds.Options)) (*rds.CreateDBParameterGroupOutput, error) {
	f.created = append(f.created, aws.ToString(in.DBParameterGroupName))
	return &rds.CreateDBParameterGroupOutput{}, nil
}

func (f *fakeParamAPI) ModifyDBParameterGroup(_ context.Context, in *rds.ModifyDBParameterGroupInput, _ ...func(*rds.Options)) (*rds.ModifyDBParameterGroupOutput, error) {
	if len(in.Parameters) > 20 {
		return nil, fmt.Errorf("exceeded 20 parameter batch limit: %d", len(in.Parameters))
	}
	if f.modifyCalls == nil {
		f.modifyCalls = make(map[string][][]rdstypes.Parameter)
	}
	name := aws.ToString(in.DBParameterGroupName)
	f.modifyCalls[name] = append(f.modifyCalls[name], in.Parameters)
	return &rds.ModifyDBParameterGroupOutput{}, nil
}

func TestCloneForUpgrade_BatchesAndFlagsRemovedGUCs(t *testing.T) {
	var srcParams []rdstypes.Parameter
	var dstCatalog []rdstypes.Parameter

	// 22 valid parameters (forces >20 batch split) + 1 removed parameter (stats_temp_directory).
	for i := 1; i <= 22; i++ {
		name := fmt.Sprintf("custom_param_%02d", i)
		applyType := "dynamic"
		if i == 1 {
			name = "shared_preload_libraries"
			applyType = "static"
		}
		p := rdstypes.Parameter{
			ParameterName:  aws.String(name),
			ParameterValue: aws.String("pg_stat_statements"),
			ApplyType:      aws.String(applyType),
			IsModifiable:   aws.Bool(true),
		}
		srcParams = append(srcParams, p)
		dstCatalog = append(dstCatalog, p)
	}

	srcParams = append(srcParams, rdstypes.Parameter{
		ParameterName:  aws.String("stats_temp_directory"),
		ParameterValue: aws.String("/rdsdbdata/tmp"),
		ApplyType:      aws.String("dynamic"),
		IsModifiable:   aws.Bool(true),
	})

	api := &fakeParamAPI{
		sourceUserParams: srcParams,
		targetCatalog:    dstCatalog,
	}

	res, err := CloneForUpgrade(
		context.Background(),
		api,
		"11111111-2222-3333-4444-555555555555",
		"prod-pg14-custom",
		"postgres14",
		"postgres17",
		nil,
	)
	if err != nil {
		t.Fatalf("CloneForUpgrade failed: %v", err)
	}

	if len(res.CopiedParameters) != 22 {
		t.Errorf("expected 22 copied parameters, got %d", len(res.CopiedParameters))
	}
	if len(res.DroppedParameters) != 1 {
		t.Fatalf("expected 1 dropped parameter (stats_temp_directory), got %v", res.DroppedParameters)
	}
	if len(api.modifyCalls[res.SourceCloneName]) != 2 {
		t.Errorf("expected 2 batched ModifyDBParameterGroup calls for 23 source params, got %d", len(api.modifyCalls[res.SourceCloneName]))
	}
	if len(api.modifyCalls[res.TargetCloneName]) != 2 {
		t.Errorf("expected 2 batched ModifyDBParameterGroup calls for 22 target params, got %d", len(api.modifyCalls[res.TargetCloneName]))
	}
}
