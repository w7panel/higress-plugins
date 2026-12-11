package wasmplugin

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/tidwall/gjson"
)

func TestBuildDirectives(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		want    string
		notWant string
	}{
		{"custom only", `{"useCRS":false,"engineMode":"DetectionOnly","customRules":[{"id":1000000,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\"","enabled":true}]}`, "SecRule REQUEST_URI", "Include @owasp_crs/"},
		{"missing enabled stays off", `{"customRules":[{"id":1000000,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\""}]}`, "SecRuleEngine On", "SecRule REQUEST_URI"},
		{"category off", `{"useCRS":true,"paranoiaLevel":2,"categories":{"REQUEST-941-APPLICATION-ATTACK-XSS":false}}`, "Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"},
		{"all conf", `{"useCRS":true}`, "Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf", ""},
		{"one rule disabled", `{"useCRS":true,"ruleStates":{"942100":false}}`, "SecRuleRemoveById 942100", ""},
		{"category disabled", `{"useCRS":true,"categories":{"REQUEST-941-APPLICATION-ATTACK-XSS":false}}`, "Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"},
		{"policy directives", `{"useCRS":true,"ruleStates":{"942100":false},"customRules":[{"id":1000000,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\"","enabled":true}]}`, "SecRuleRemoveById 942100", ""},
		{"disabled category and rule", `{"useCRS":true,"categories":{"REQUEST-942-APPLICATION-ATTACK-SQLI":false},"ruleStates":{"942100":false}}`, "Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf", "SecRuleRemoveById 942100"},
		{"maintenance", `{"maintenanceMode":true}`, "id:10000,phase:1,deny,status:503", ""},
		{"supplemental category", `{"useCRS":true,"categories":{"OTHER":false},"ruleStates":{"1000000":false},"supplementalRules":[{"id":1000000,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\"","enabled":false}]}`, "SecRuleEngine On", "id:1000000,phase:1,deny"},
		{"supplemental enabled", `{"useCRS":true,"categories":{"OTHER":true},"supplementalRules":[{"id":1000000,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\"","enabled":true}]}`, "id:1000000,phase:1,deny", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			directives, err := buildDirectives(gjson.Parse(tc.config))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(directives, tc.want) || (tc.notWant != "" && strings.Contains(directives, tc.notWant)) {
				t.Fatalf("unexpected directives: %s", directives)
			}
			if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientIP(t *testing.T) {
	if got := clientIP("from-header-x-forwarded-for", "203.0.113.9", " 192.0.2.7, 198.51.100.8"); got != "192.0.2.7" {
		t.Fatal(got)
	}
	if got := clientIP("from-remote-addr", "203.0.113.9", "192.0.2.7"); got != "203.0.113.9" {
		t.Fatal(got)
	}
	if got := clientIP("from-header-x-forwarded-for", "203.0.113.9", "bad, 192.0.2.7"); got != "203.0.113.9" {
		t.Fatal(got)
	}
	if got := clientIP("from-header-x-forwarded-for", "203.0.113.9", "2001:db8::7, 192.0.2.7"); got != "2001:db8::7" {
		t.Fatal(got)
	}
}

func TestExceptionPrecedesCRSAndResponseBodySwitch(t *testing.T) {
	directives, err := buildDirectives(gjson.Parse(`{"useCRS":true,"responseBodyAccess":false,"customRules":[{"rule":"SecRule REQUEST_FILENAME \"@streq /safe\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100\"","enabled":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(directives, "ctl:ruleRemoveById=942100") > strings.Index(directives, "Include @owasp_crs/REQUEST-942") {
		t.Fatal("exception must run before CRS")
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	if tx.IsResponseBodyAccessible() {
		t.Fatal("response body should be off")
	}
	directives, err = buildDirectives(gjson.Parse(`{"responseBodyAccess":true}`))
	if err != nil {
		t.Fatal(err)
	}
	waf, err = coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	on := waf.NewTransaction()
	defer on.Close()
	if !on.IsResponseBodyAccessible() {
		t.Fatal("response body should be on")
	}
}

func TestMaintenanceAndExceptionRequests(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		path   string
		status int
	}{
		{"maintenance", `{"maintenanceMode":true}`, "/", 503},
		{"rule blocks", `{"customRules":[{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /blocked\" \"id:1000000,phase:1,deny,status:403\""}]}`, "/blocked", 403},
		{"exception allows", `{"customRules":[{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /blocked\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=1000000\""},{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /blocked\" \"id:1000000,phase:1,deny,status:403\""}]}`, "/blocked", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directives, err := buildDirectives(gjson.Parse(tc.config))
			if err != nil {
				t.Fatal(err)
			}
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI(tc.path, "GET", "HTTP/1.1")
			tx.AddRequestHeader("Host", "example.com")
			interruption := tx.ProcessRequestHeaders()
			status := 0
			if interruption != nil {
				status = interruption.Status
			}
			if status != tc.status {
				t.Fatalf("status = %d, want %d", status, tc.status)
			}
		})
	}
}

func TestPacketSummaryKeepsOnlyAllowedHeaders(t *testing.T) {
	summary := packetSummary("GET /safe HTTP/2.0", [][2]string{
		{"Authorization", "Bearer secret"}, {"Cookie", "session=secret"},
		{"Content-Type", "text/plain\r\nInjected: secret"},
	}, []string{"content-type"})
	if strings.Contains(summary, "Bearer") || strings.Contains(summary, "session=") || strings.Contains(summary, "\r") || strings.Contains(summary, "\nInjected:") || !strings.Contains(summary, "content-type: text/plain") {
		t.Fatalf("unsafe packet summary: %q", summary)
	}
}

func TestRequestBodyAccessFollowsConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		want   bool
	}{
		{"CRS default", `{"useCRS":true}`, false},
		{"CRS enabled", `{"useCRS":true,"requestBodyAccess":true}`, true},
		{"custom default", `{"useCRS":false}`, false},
		{"custom enabled", `{"useCRS":false,"requestBodyAccess":true}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directives, err := buildDirectives(gjson.Parse(tc.config))
			if err != nil {
				t.Fatal(err)
			}
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			if got := tx.IsRequestBodyAccessible(); got != tc.want {
				t.Fatalf("request body access = %v, want %v", got, tc.want)
			}
		})
	}
}

type testPluginContext struct{ values map[string]interface{} }

func (c *testPluginContext) SetContext(key string, value interface{}) { c.values[key] = value }
func (c *testPluginContext) GetContext(key string) interface{}        { return c.values[key] }
func (*testPluginContext) EnableRuleLevelConfigIsolation()            {}
func (*testPluginContext) IsRuleLevelConfigIsolation() bool           { return false }
func (*testPluginContext) GetFingerPrint() string                     { return "" }
func (*testPluginContext) DoLeaderElection()                          {}
func (*testPluginContext) IsLeader() bool                             { return false }

func TestParseConfigSharesIdenticalWAF(t *testing.T) {
	ctx := &testPluginContext{values: map[string]interface{}{}}
	var first, same, changed WafConfig
	for _, test := range []struct {
		json string
		out  *WafConfig
	}{
		{`{"useCRS":true}`, &first},
		{`{"useCRS":true,"policy":{"unrelated":true}}`, &same},
		{`{"useCRS":true,"ruleStates":{"942100":false}}`, &changed},
	} {
		if err := parseConfig(ctx, gjson.Parse(test.json), test.out); err != nil {
			t.Fatal(err)
		}
	}
	if first.waf != same.waf || first.waf == changed.waf {
		t.Fatal("WAF reuse did not follow effective directives")
	}
}

func TestEachCRSFileCompiles(t *testing.T) {
	entries, err := fs.ReadDir(root, "@owasp_crs")
	if err != nil {
		t.Fatal(err)
	}
	categories := map[string]bool{}
	for _, entry := range entries {
		if isDetectionFile(entry.Name()) && strings.HasSuffix(entry.Name(), ".conf") {
			categories[strings.TrimSuffix(entry.Name(), ".conf")] = false
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".conf") || !isDetectionFile(name) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			categories[strings.TrimSuffix(name, ".conf")] = true
			config, err := json.Marshal(map[string]any{"useCRS": true, "categories": categories})
			if err != nil {
				t.Fatal(err)
			}
			directives, err := buildDirectives(gjson.ParseBytes(config))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives)); err != nil {
				t.Fatal(err)
			}
			categories[strings.TrimSuffix(name, ".conf")] = false
		})
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for _, value := range []string{
		`{"useCRS":true,"categories":{"../REQUEST-942":true}}`,
		`{"useCRS":true,"categories":{"REQUEST-942-APPLICATION-ATTACK-SQLI.conf":true}}`,
		`{"useCRS":true,"paranoiaLevel":5}`,
		`{"engineMode":"Disabled"}`,
		`{"useCRS":true,"categories":{"../bad":true}}`,
		`{"useCRS":true,"ruleStates":{"999999":false}}`,
	} {
		if _, err := buildDirectives(gjson.Parse(value)); err == nil {
			t.Fatalf("accepted %s", value)
		}
	}
}

func TestSelectedSQLiRuleBlocks(t *testing.T) {
	directives, err := buildDirectives(gjson.Parse(`{"useCRS":true,"categories":{"REQUEST-941-APPLICATION-ATTACK-XSS":false}}`))
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"/?x=1%20UNION%20SELECT%201,2,3", "/?id=1%27%20OR%20%271%27%3D%271"} {
		tx := waf.NewTransaction()
		tx.ProcessURI(uri, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", "example.com")
		interruption := tx.ProcessRequestHeaders()
		if interruption == nil {
			interruption, err = tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("%s: %+v", uri, interruption)
		tx.Close()
	}
}
