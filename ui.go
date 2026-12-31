package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// ---- OWL UI KIT (cyan "owl" house style) — stdlib only. ---------------------
const (
	R   = "\033[91m"
	GRN = "\033[92m"
	YLW = "\033[93m"
	CY  = "\033[96m"
	W   = "\033[97m"
	B   = "\033[1m"
	X   = "\033[0m"
	MG  = "\033[95m"
	DIM = "\033[2m"
	OR  = "\033[38;5;208m"
	GY  = "\033[90m"
	// legacy aliases (kept so older call-sites compile) — remapped to cyan house style
	DR = "\033[96m"
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }

func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}

func clear() { fmt.Print("\033[H\033[2J") }

func rule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func line(w int) { fmt.Println(col(strings.Repeat("─", w), CY)) }

func okMsg(s string) { fmt.Println("  " + col("[✔] ", GRN+B) + col(s, W)) }

func errMsg(s string) { fmt.Println("  " + col("[✘] ", R+B) + col(s, R)) }

func warnMsg(s string) { fmt.Println("  " + col("[!] ", OR+B) + col(s, YLW)) }

func info(s string) { fmt.Println("  " + col("[*] ", CY) + col(s, DIM+W)) }

func banner() {
	fmt.Println(col(BANNER, CY))
	fmt.Println("  " + col(SUITE+"  ", B+MG) + col("v"+VERSION, YLW))
	fmt.Println("  " + col(SUBLINE, W))
	fmt.Println()
	fmt.Println("  " + col("Developer : ", DIM) + col(AUTHOR, CY) +
		col("   |   Website : ", DIM) + col(WEBSITE, CY))
	rule()
	fmt.Println()
}

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string) string {
	fmt.Print("  " + col("[»] ", YLW) + col(label+": ", W))
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		fmt.Println()
		os.Exit(0)
	}
	return strings.TrimSpace(s)
}

func pause() {
	fmt.Print(col("\n  [↩] Press Enter to continue...", YLW))
	stdin.ReadString('\n')
}

func stripANSI(s string) string {
	out := []rune{}
	esc := false
	for _, r := range s {
		if r == '\033' {
			esc = true
			continue
		}
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func visw(s string) int { return len([]rune(stripANSI(s))) }

func pad(s string, n int) string {
	if visw(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-visw(s))
}

func menu(title string, items []string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Printf("   %s  %s\n", col(fmt.Sprintf("[%02d]", i+1), CY+B), col(it, W))
	}
	fmt.Println("   " + col("[ H]", YLW+B) + "  " + col("Help & usage", YLW))
	fmt.Println("   " + col("[00]", GY) + "  " + col("Exit", GY))
	fmt.Println()
	return prompt("select")
}

func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = visw(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && visw(c) > w[i] {
				w[i] = visw(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), B+CY))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", DIM))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), DIM))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			rb.WriteString(col(pad(v, w[i]), W))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", DIM))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

const BANNER = `
 ██████╗ ██╗ ██████╗███╗   ███╗██████╗ ████████╗██╗   ██╗███╗   ██╗███╗   ██╗███████╗██╗     
██╔═══██╗██║██╔════╝████╗ ████║██╔══██╗╚══██╔══╝██║   ██║████╗  ██║████╗  ██║██╔════╝██║     
██║   ██║██║██║     ██╔████╔██║██████╔╝   ██║   ██║   ██║██╔██╗ ██║██╔██╗ ██║█████╗  ██║     
██║   ██║██║██║     ██║╚██╔╝██║██╔═══╝    ██║   ██║   ██║██║╚██╗██║██║╚██╗██║██╔══╝  ██║     
╚██████╔╝██║╚██████╗██║ ╚═╝ ██║██║        ██║   ╚██████╔╝██║ ╚████║██║ ╚████║███████╗███████╗
 ╚═════╝ ╚═╝ ╚═════╝╚═╝     ╚═╝╚═╝        ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚══════╝
`
