package pricing

import (
	"fmt"
	"strconv"
	"strings"
)

var sizeToVCPU = map[string]int{
	"nano":    2,
	"micro":   2,
	"small":   2,
	"medium":  2,
	"large":   2,
	"xlarge":  4,
	"2xlarge": 8,
}

// Legacy single-vCPU instance classes in RDS.
var singleVCPUOverrides = map[string]int{
	"db.t1.micro":  1,
	"db.t2.micro":  1,
	"db.t2.small":  1,
	"db.m1.small":  1,
	"db.m1.medium": 1,
	"db.m3.medium": 1,
}

// VCPUsForInstanceClass returns the vCPU count for an RDS provisioned DBInstanceClass.
// Returns (0, true, nil) when class == "db.serverless".
func VCPUsForInstanceClass(class string) (vcpus int, serverless bool, err error) {
	c := strings.TrimSpace(strings.ToLower(class))
	if c == "" {
		return 0, false, fmt.Errorf("empty DBInstanceClass")
	}
	if c == "db.serverless" {
		return 0, true, nil
	}
	if override, ok := singleVCPUOverrides[c]; ok {
		return override, false, nil
	}

	parts := strings.Split(c, ".")
	if len(parts) < 3 || parts[0] != "db" {
		return 0, false, fmt.Errorf("unrecognized DBInstanceClass %q", class)
	}
	size := parts[len(parts)-1]

	if v, ok := sizeToVCPU[size]; ok {
		return v, false, nil
	}

	if strings.HasSuffix(size, "xlarge") {
		multStr := strings.TrimSuffix(size, "xlarge")
		mult, parseErr := strconv.Atoi(multStr)
		if parseErr == nil && mult > 0 {
			return mult * 4, false, nil
		}
	}

	return 0, false, fmt.Errorf("unknown vCPU count for DBInstanceClass %q", class)
}
