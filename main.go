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
)

const (
	APPNAME  = "OICMPTunnel"
	SUITE    = "Owl Network Suite"
	TAGLINE  = "ICMP / ICMPv6 Covert-Channel Detector"
	SUBLINE  = "Echo tunnels · payload entropy · beacon timing · size anomalies · MITRE"
	VERSION  = "2.0"
	CATEGORY = "ONet"
	AUTHOR   = "khaled.s.haddad"
	WEBSITE  = "owlsec.org"
)

var (
	fLog     = flag.String("log", "", "ICMP log file")
	fPcap    = flag.String("pcap", "", "PCAP with ICMP")
	fThresh  = flag.Float64("threshold", 20, "min score to report")
	fFormat  = flag.String("format", "txt", "report format")
	fOutput  = flag.String("output", "", "write to FILE")
	fNoColor = flag.Bool("no-color", false, "disable colour")
	fDemo    = flag.Bool("demo", false, "run demonstration")
	fSelf    = flag.Bool("selftest", false, "run built-in self-tests and exit")
	fVersion = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + "  oicmptunnel [flags]       (no flags -> interactive TUI)")
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", CY+B))
	fmt.Println("    Detect ICMP / ICMPv6 covert channels and tunnels from PCAP or logs. Scores")
	fmt.Println("    flows by payload entropy, size, uniqueness, echo asymmetry, beacon timing")
	fmt.Println("    and non-echo types. Fully offline; nothing is sent on the wire.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	helpRow("--pcap FILE", "analyze ICMP from a pcap/pcapng capture")
	helpRow("--log FILE", "analyze ICMP from a text log (src dst type payload)")
	helpRow("--threshold N", "minimum flow score to report (default 20)")
	helpRow("--format FMT", "report format: txt|md|json|csv|sarif")
	helpRow("--output FILE", "write report to FILE instead of stdout")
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
	if err := writeOutput(*fOutput, renderReport(*fFormat, buildReport(target, fs))); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
}

func runCLI() {
	var pkts []ICMPPacket
	target := "icmp"
	if *fLog != "" {
		lines, err := readLinesFromFile(*fLog)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		for _, ln := range lines {
			if p, ok := parseICMPLogLine(ln); ok {
				pkts = append(pkts, p)
			}
		}
		target = *fLog
	}
	if *fPcap != "" {
		b, err := os.ReadFile(*fPcap)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		pf, err := parsePcap(b)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		pkts = append(pkts, extractICMPFromPcap(pf)...)
		target = *fPcap
	}
	flows := profileICMP(pkts)
	var filtered []ICMPFlow
	for _, f := range flows {
		if f.Score >= *fThresh {
			filtered = append(filtered, f)
		}
	}
	emitReport(icmpFindings(filtered), target)
}

func runDemo() {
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
	printFindingsTable(fs)
	printSummary(summarize(fs))
	okMsg("demo complete")
}

var lastFS []Finding
