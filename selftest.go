package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
//  Self-test (--selftest): exercise the scoring engine on known vectors.
// ---------------------------------------------------------------------------

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, ok bool) {
		if ok {
			pass++
			fmt.Println("  " + col("[✔] ", GRN+B) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R+B) + col(name, R))
		}
	}

	// 1-2: entropy sanity
	check("entropy: constant bytes -> 0", shannonEntropy(repeatByte(0x41, 64)) < 0.01)
	rnd := make([]byte, 256)
	for i := range rnd {
		rnd[i] = byte(i)
	}
	check("entropy: uniform bytes -> ~8", shannonEntropy(rnd) > 7.5)

	// 3: demo packets
	pkts := demoICMP()
	check("demo packets generated", len(pkts) > 20)

	// 4-6: profiling + covert flow detection
	flows := profileICMP(pkts)
	check("profiling yields flows", len(flows) >= 2)
	var covert *ICMPFlow
	for i := range flows {
		if strings.Contains(flows[i].SrcDst, "10.0.0.66") {
			covert = &flows[i]
		}
	}
	check("covert flow (10.0.0.66) profiled", covert != nil)
	if covert != nil {
		check("covert flow scored high", covert.Score >= 40 && covert.AvgEntropy > 6.5)
	}

	// 7: findings include an ICMP-tunnel finding
	fs := icmpFindings(flows)
	hasTun := false
	for _, f := range fs {
		if f.Category == "icmp-tunnel" && sevRank(f.Severity) >= sevRank(SevMedium) {
			hasTun = true
		}
	}
	check("findings flag ICMP tunnel", hasTun)

	// 8: log line parser
	_, ok := parseICMPLogLine("10.0.0.5 8.8.8.8 8 0 1 1 56")
	check("log line parsed", ok)
	_, bad := parseICMPLogLine("garbage")
	check("bad log line rejected", !bad)

	// 9-11: report exporters
	rep := buildReport("selftest", fs)
	check("summary totals findings", rep.Summary.Total == len(fs))
	js := renderReport("json", rep)
	var jv interface{}
	check("json report valid", json.Unmarshal([]byte(js), &jv) == nil)
	check("sarif report has schema", strings.Contains(renderReport("sarif", rep), "sarif"))

	fmt.Println()
	line(64)
	if fail == 0 {
		fmt.Println("  " + col(fmt.Sprintf("[✔] self-test PASSED — %d/%d checks", pass, pass), GRN+B))
		return 0
	}
	fmt.Println("  " + col(fmt.Sprintf("[✘] self-test FAILED — %d passed, %d failed", pass, fail), R+B))
	return 1
}
