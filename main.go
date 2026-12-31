// ============================================================================
// OICMPTunnel — ICMP Tunnel Detector
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const (
	APPNAME  = "OICMPTunnel"
	SUITE    = "Owl Network Suite"
	TAGLINE  = "ICMP / ICMPv6 Covert-Channel Detector"
	SUBLINE  = "Echo tunnels · payload entropy · beacon timing · size anomalies · MITRE"
	VERSION  = "2.0.0"
	CATEGORY = "ONet"
	AUTHOR   = "khaled.s.haddad"
	WEBSITE  = "owlsec.org"
)

var (
	fLog      = flag.String("log", "", "ICMP log file")
	fPcap     = flag.String("pcap", "", "PCAP with ICMP")
	fThresh   = flag.Float64("threshold", 20, "min score to report")
	fFormat   = flag.String("format", "", "report format")
	fOutput   = flag.String("output", "", "write to FILE")
	fBaseline = flag.String("baseline", "", "compare with an earlier JSON report")
	fCompare  = flag.String("compare", "", "OLD.json,NEW.json: compare two reports")
	fNoColor  = flag.Bool("no-color", false, "disable colour")
	fDemo     = flag.Bool("demo", false, "run demonstration")
	fSelf     = flag.Bool("selftest", false, "run built-in self-tests and exit")
	fVersion  = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + "  oicmptunnel [flags]       (no flags -> interactive TUI)")
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", CY+B))
	fmt.Println("    Detect ICMP / ICMPv6 covert channels and tunnels from PCAP or logs. Scores")
	fmt.Println("    flows by payload entropy, size, uniqueness, missing replies and non-echo")
	fmt.Println("    types; ordinary pings and router messages score 0. Fully offline; nothing is sent on the wire.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	helpRow("--pcap FILE", "analyze ICMP from a pcap/pcapng capture")
	helpRow("--log FILE", "text log: SRC DST TYPE CODE ID SEQ [SIZE [HEX]]")
	helpRow("--threshold N", "minimum flow score to report (default 20)")
	helpRow("--format FMT", "txt|md|json|csv|sarif|html (default: ending of --output)")
	helpRow("--output FILE", "write report to FILE instead of stdout")
	helpRow("--baseline FILE", "show what changed since an earlier JSON report")
	helpRow("--compare A,B", "compare two JSON reports")
	helpRow("--demo", "run a self-contained synthetic demonstration")
	helpRow("--selftest", "run built-in self-tests and exit")
	helpRow("--no-color", "disable ANSI colors")
	helpRow("--version", "print version and exit")
	helpRow("-h, --help", "show this help")
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Println("    oicmptunnel                                 # interactive TUI")
	fmt.Println("    oicmptunnel --demo                          # synthetic walkthrough")
	fmt.Println("    oicmptunnel --pcap cap.pcap                 # scan a capture")
	fmt.Println("    oicmptunnel --pcap cap.pcap --format sarif --output icmp.sarif")
	fmt.Println("    oicmptunnel --log icmp.log --threshold 30   # stricter reporting")
	fmt.Println()
	fmt.Println("  " + col("EXIT CODES", CY+B))
	fmt.Println("    0 done, 1 unreadable input, 2 wrong usage, 3 critical or high finding")
	fmt.Println()
	fmt.Println("  " + col("ATT&CK", CY+B) + "  T1095 Non-Application Layer Protocol · T1572 Protocol Tunneling")
	line(64)
}

func helpRow(a, b string) {
	fmt.Printf("    %s %s\n", col(pad(a, 16), W), col(b, GY))
}

func main() {
	usePackages()
	netUseAll()
	extraUseAll()
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fCompare != "" {
		os.Exit(compareFiles(*fCompare, *fFormat, *fOutput))
	}
	if *fVersion {
		fmt.Printf("%s %s (%s)\n", APPNAME, VERSION, CATEGORY)
		return
	}
	if *fSelf {
		os.Exit(runSelfTest())
	}
	if *fDemo {
		runDemo()
		return
	}
	if *fLog != "" || *fPcap != "" {
		runCLI()
		return
	}
	interactive()
}

func emitReport(fs []Finding, target string) {
	r := buildReport(target, fs)
	if *fBaseline != "" {
		os.Exit(compareWith(*fBaseline, r, *fFormat, *fOutput))
	}
	if err := writeOutput(*fOutput, renderReport(*fFormat, r)); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
	if r.Summary.Critical+r.Summary.High > 0 {
		os.Exit(3) // lets scripts act on the result
	}
}

// loadICMP reads a capture (pcap, pcapng) or a text log.
func loadICMP(path string) ([]ICMPPacket, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pkts []ICMPPacket
	if caps, err := readCapture(b); err == nil {
		pkts = extractICMP(caps)
	} else {
		for _, ln := range strings.Split(string(b), "\n") {
			if p, ok := parseICMPLogLine(ln); ok {
				pkts = append(pkts, p)
			}
		}
	}
	if len(pkts) == 0 {
		return nil, fmt.Errorf("%s: no ICMP packet in it (expected pcap, pcapng or a log with SRC DST TYPE CODE ID SEQ [SIZE [HEX]])", path)
	}
	return pkts, nil
}

func runCLI() {
	var pkts []ICMPPacket
	var target []string
	for _, in := range []string{*fLog, *fPcap} {
		if in == "" {
			continue
		}
		list, err := loadICMP(in)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		pkts = append(pkts, list...)
		target = append(target, in)
	}
	flows := profileICMP(pkts)
	var filtered []ICMPFlow
	for _, f := range flows {
		if f.Score >= *fThresh {
			filtered = append(filtered, f)
		}
	}
	emitReport(icmpFindings(filtered), strings.Join(target, " + "))
}

func runDemo() {
	if *fOutput != "" {
		if err := writeOutput(*fOutput, renderReport(*fFormat, buildReport("synthetic demo", icmpFindings(profileICMP(demoICMP()))))); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		okMsg("wrote " + *fOutput)
		return
	}
	banner()
	okMsg("OICMPTunnel demonstration")
	pkts := demoICMP()
	info(fmt.Sprintf("packets=%d", len(pkts)))
	flows := profileICMP(pkts)
	var rows [][]string
	for _, f := range flows {
		rows = append(rows, []string{f.SrcDst, fmt.Sprintf("%d", f.Count), fmt.Sprintf("%.0f", f.AvgSize),
			fmt.Sprintf("%.2f", f.AvgEntropy), fmt.Sprintf("%.0f", f.Score), f.Grade})
	}
	table([]string{"FLOW", "N", "AVG-SZ", "AVG-H", "SCORE", "GRADE"}, rows)
	fs := icmpFindings(flows)
	lastFS, lastTarget = fs, "synthetic demo"
	printFindingsTable(fs)
	printSummary(summarize(fs))
	okMsg("demo complete")
}

// the last analysis of the menu, for the export
var (
	lastFS     []Finding
	lastTarget string
)
