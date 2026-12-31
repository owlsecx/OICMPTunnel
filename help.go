package main

import (
	"fmt"
	"strings"
)

// ============================================================================
//  Help & Usage  (interactive menu [H])  +  self-test
// ============================================================================

var owlHelpAbout = []string{
	"OICMPTunnel is an OFFLINE detector for ICMP / ICMPv6 covert channels and " +
		"tunnels (ptunnel, icmptunnel, Loki-style C2). It reads a pcap/pcapng capture " +
		"or a text log and never sends anything on the wire.",
	"",
	"It profiles each src→dst flow and scores it on payload entropy, payload size, " +
		"unique-payload ratio, echo request/reply asymmetry, non-echo ICMP types and " +
		"beacon timing (low jitter). Flows above the threshold become findings graded " +
		"and mapped to MITRE ATT&CK T1095 / T1572.",
}

var owlHelpFlow = []string{
	"Pick [3] Run synthetic demo first to see a full scored walkthrough.",
	"Then [2] Analyse PCAP on your own capture, or [1] Analyse ICMP log for text logs.",
	"Use [4] Explain scoring to understand how each flow score is built.",
	"Use [5] to export the last analysis, [6] to compare two JSON reports.",
	"Type the number and press Enter. [00] exits, [H] opens this help.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Analyse ICMP log — text log: SRC DST TYPE CODE ID SEQ SIZE [HEXPAYLOAD]."},
	{"6", "Compare two reports — new and resolved findings of two JSON reports."},
	{"2", "Analyse PCAP — read ICMP/ICMPv6 from a pcap/pcapng capture."},
	{"3", "Run synthetic demo — built-in normal ping + covert channel sample."},
	{"4", "Explain scoring — the weighted factors behind each flow score."},
	{"5", "Export the last analysis — txt/md/json/csv/sarif/html."},
	{"H", "This help & usage screen (two pages)."},
	{"00", "Exit."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "High payload entropy (~8.0 bits/byte) on ICMP echo = likely encrypted tunnel."},
	{"*", "Normal ping payloads are fixed/low-entropy; many unique large payloads are suspicious."},
	{"*", "Low inter-packet jitter (CV < 0.2) over many packets flags beaconing."},
	{"*", "--threshold raises the bar; raise it to cut noise, lower it to catch slow tunnels."},
	{"*", "--demo needs no capture; --selftest validates the scoring engine offline."},
	{"*", "Authorized monitoring only. This tool classifies captured traffic; it never probes."},
}

func owlHelpCLI() { usage() }

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}
