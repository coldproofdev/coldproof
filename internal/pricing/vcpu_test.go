package pricing

import "testing"

func TestVCPUsForInstanceClass(t *testing.T) {
	cases := []struct {
		class      string
		wantVCPUs  int
		serverless bool
		wantErr    bool
	}{
		{"db.t4g.micro", 2, false, false},
		{"db.t2.micro", 1, false, false},
		{"db.m6g.large", 2, false, false},
		{"db.r6g.xlarge", 4, false, false},
		{"db.r6i.2xlarge", 8, false, false},
		{"db.r7g.16xlarge", 64, false, false},
		{"db.serverless", 0, true, false},
		{"invalid", 0, false, true},
	}

	for _, tc := range cases {
		got, svl, err := VCPUsForInstanceClass(tc.class)
		if (err != nil) != tc.wantErr {
			t.Errorf("VCPUsForInstanceClass(%q) err=%v, wantErr=%v", tc.class, err, tc.wantErr)
			continue
		}
		if got != tc.wantVCPUs || svl != tc.serverless {
			t.Errorf("VCPUsForInstanceClass(%q) = (%d, %v), want (%d, %v)", tc.class, got, svl, tc.wantVCPUs, tc.serverless)
		}
	}
}
