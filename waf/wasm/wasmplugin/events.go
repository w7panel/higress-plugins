package wasmplugin

import (
	"encoding/json"
	"strconv"
	"strings"

	ctypes "github.com/corazawaf/coraza/v3/types"
	"github.com/higress-group/proxy-wasm-go-sdk/proxywasm"
	"github.com/higress-group/wasm-go/pkg/wrapper"
)

func packetSummary(first string, headers [][2]string, allowed []string) string {
	var lines []string
	lines = append(lines, strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, first))
	for _, header := range headers {
		for _, name := range allowed {
			if strings.EqualFold(header[0], name) {
				value := strings.Map(func(r rune) rune {
					if r == '\r' || r == '\n' {
						return ' '
					}
					return r
				}, header[1])
				if len(value) > 256 {
					value = value[:256]
				}
				lines = append(lines, name+": "+value)
				break
			}
		}
	}
	result := strings.Join(lines, "\n")
	if len(result) > 2048 {
		result = result[:2048]
	}
	return result + "\n\n[报文体未采集]"
}

func logWafEvent(ctx wrapper.HttpContext, tx ctypes.Transaction) {
	ruleID := 0
	for _, match := range tx.MatchedRules() {
		id := match.Rule().ID()
		if !strings.Contains(match.Rule().Raw(), "ctl:ruleRemoveById") && (id >= 1000000 || match.Message() != "" && id >= 900000 && id != 949110 && id != 959100) {
			ruleID = id
			break
		}
	}
	interruption := tx.Interruption()
	if ruleID == 0 && interruption == nil {
		return
	}
	if ruleID == 0 && interruption != nil {
		ruleID = interruption.RuleID
	}
	get := func(key string) string { value, _ := ctx.GetContext(key).(string); return value }
	if get("wafRouteNamespace") == "" || get("wafAuthority") == "" {
		return
	}
	status, _ := ctx.GetContext("wafStatus").(int)
	action := "observe"
	if interruption != nil {
		action = "block"
		if interruption.Status != 0 {
			status = interruption.Status
		} else {
			status = 403
		}
	}
	responseRaw := get("wafResponseRaw")
	if responseRaw == "" {
		responseRaw = "HTTP/2.0 " + strconv.Itoa(status)
	}
	event := map[string]any{
		"log_type": "waf_event", "route_namespace": get("wafRouteNamespace"),
		"authority": get("wafAuthority"), "path": get("wafPath"), "method": get("wafMethod"),
		"source_ip": get("wafSourceIP"), "rule_id": ruleID, "action": action, "status_code": status,
		"request_raw": get("wafRequestRaw"), "response_raw": responseRaw,
	}
	if payload, err := json.Marshal(event); err == nil {
		proxywasm.LogInfof("WAF_EVENT_JSON:%s", payload)
	}
}
