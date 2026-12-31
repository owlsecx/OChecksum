package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OChecksum [OPTIONS] FILE…             (no arguments = interactive menu)")
	u.P("With plain FILE arguments it prints GNU-style lines, like sha256sum.")
	u.H("Actions")
	u.F("FILE…", "Hash files with --algo (default from Settings)")
	u.F("--all FILE", "Every algorithm for one file")
	u.F("--text TEXT", "Hash a string (with --algo or --all)")
	u.F("--tree DIR", "Hash every file under DIR")
	u.F("--create DIR", "Write a manifest (-o OUT, --format)")
	u.F("--verify MANIFEST", "Verify files (--base DIR, --new, --quiet)")
	u.F("--check FILE HASH", "Compare a file with an expected hash")
	u.F("--compare A B", "Compare two files")
	u.F("--dirdiff A B", "Compare two directories")
	u.F("--dupes DIR", "Find duplicate files (--min-size BYTES)")
	u.F("--hmac FILE|--text T --key K", "Keyed hash")
	u.F("--identify HASH", "Guess a hash's algorithm")
	u.F("--bench", "Algorithm speed test")
	u.F("--list", "List algorithms")
	u.H("Options")
	u.F("-a, --algo NAME", "md5, sha1, sha256, sha512, sha3-256, crc32 …")
	u.F("-o, --out FILE", "Manifest output file")
	u.F("--format gnu|bsd|sfv|json", "Manifest format (default gnu)")
	u.F("--include GLOB", "Only file names matching GLOB")
	u.F("--exclude LIST", "Comma list of names/globs to skip")
	u.F("--no-hidden", "Skip hidden files and folders")
	u.F("-j, --workers N", "Parallel workers")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Also save the report (.txt .json .html)")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.F("-h, --help", "Show this help")
	u.P("")
	u.P("Exit status: 0 = OK, 1 = mismatch / missing / different, 2 = usage error.")
}

// notesToStderr is for plain output that goes into a file or a pipe.
func notesToStderr(r *Report) int {
	for _, n := range r.Notes {
		fmt.Fprintln(os.Stderr, appName+": "+n)
	}
	return r.exitCode
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		algoS, all, text, tree, create, out, format, verify, base, check, compare string
		dirdiff, dupes, hmacF, key, identify, include, exclude, saveFile          string
		newF, quiet, bench, list, noHidden, jsonOut, noCol, version, help         bool
		workers                                                                   int
		minSize                                                                   int64
	)
	fs.StringVar(&algoS, "algo", "", "")
	fs.StringVar(&algoS, "a", "", "")
	fs.StringVar(&all, "all", "", "")
	fs.StringVar(&text, "text", "", "")
	fs.StringVar(&tree, "tree", "", "")
	fs.StringVar(&create, "create", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&out, "o", "", "")
	fs.StringVar(&format, "format", "gnu", "")
	fs.StringVar(&verify, "verify", "", "")
	fs.StringVar(&base, "base", "", "")
	fs.BoolVar(&newF, "new", false, "")
	fs.BoolVar(&quiet, "quiet", false, "")
	fs.StringVar(&check, "check", "", "")
	fs.StringVar(&compare, "compare", "", "")
	fs.StringVar(&dirdiff, "dirdiff", "", "")
	fs.StringVar(&dupes, "dupes", "", "")
	fs.Int64Var(&minSize, "min-size", 1, "")
	fs.StringVar(&hmacF, "hmac", "", "")
	fs.StringVar(&key, "key", "", "")
	fs.StringVar(&identify, "identify", "", "")
	fs.BoolVar(&bench, "bench", false, "")
	fs.BoolVar(&list, "list", false, "")
	fs.StringVar(&include, "include", "", "")
	fs.StringVar(&exclude, "exclude", "", "")
	fs.BoolVar(&noHidden, "no-hidden", false, "")
	fs.IntVar(&workers, "workers", 0, "")
	fs.IntVar(&workers, "j", 0, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	switch {
	case help:
		cliUsage()
		return 0
	case version:
		fmt.Println(appName, appVersion)
		return 0
	case list:
		var rows [][]string
		for _, a := range algos {
			kind := "checksum"
			if a.crypto {
				kind = "cryptographic"
			}
			rows = append(rows, []string{a.name, a.tag, strconv.Itoa(a.hexLen*4) + " bits", kind})
		}
		table([]string{"Name", "Tag", "Size", "Type"}, rows, []string{cGreen, cWhite, cDim, cDim})
		return 0
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	a := findAlgo(CFG.Algo)
	if algoS != "" {
		if a = findAlgo(algoS); a == nil {
			return cliFail("unknown algorithm " + algoS + " (see --list)")
		}
	}
	if workers > 0 {
		CFG.Workers = min(workers, 64)
	}
	if noHidden {
		CFG.Hidden = false
	}
	if exclude != "" {
		CFG.Exclude = nil
		for _, p := range strings.Split(exclude, ",") {
			if p = strings.TrimSpace(p); p != "" {
				CFG.Exclude = append(CFG.Exclude, p)
			}
		}
	}
	installSignals()
	ctx := beginOp()
	defer endOp()
	show := !jsonOut && stdoutTTY
	second := func(name string) (string, int) {
		if len(pos) < 1 {
			return "", cliFail(name + " needs two arguments")
		}
		return pos[0], 0
	}

	var r *Report
	switch {
	case all != "":
		r, err = runHashFile(ctx, cleanPath(all), algos, show)
	case hmacF != "" || (key != "" && text != ""):
		if key == "" {
			return cliFail("--hmac needs --key")
		}
		var k []byte
		if k, err = parseKey(key); err == nil {
			r, err = runHMAC(ctx, cleanPath(hmacF), text, k, a)
		}
	case given["text"]:
		listA := []*algo{a}
		if algoS == "" && len(pos) == 0 && jsonOut {
			listA = algos
		}
		r = runHashText(text, listA)
		if !jsonOut && saveFile == "" && len(listA) == 1 {
			fmt.Println(r.Copy)
			return 0
		}
	case tree != "":
		r, _, err = runHashTree(ctx, cleanPath(tree), a, include, show)
		if err == nil && !jsonOut && saveFile == "" && !stdoutTTY {
			fmt.Print(r.Copy)
			return notesToStderr(r)
		}
	case create != "":
		if !map[string]bool{"gnu": true, "bsd": true, "sfv": true, "json": true}[format] {
			return cliFail("--format must be gnu, bsd, sfv or json")
		}
		var content string
		r, content, err = runCreateManifest(ctx, cleanPath(create), a, format, include, cleanPath(out), show)
		if err == nil {
			if out == "" {
				fmt.Print(content)
				return notesToStderr(r)
			}
			if err = os.WriteFile(cleanPath(out), []byte(content), 0o644); err == nil {
				r.Add("Saved to", out)
			}
		}
	case verify != "":
		var force *algo
		if algoS != "" {
			force = a
		}
		b := ""
		if base != "" {
			b = cleanPath(base)
		}
		r, err = runVerify(ctx, cleanPath(verify), b, force, newF, show)
		if err == nil && quiet {
			// keep only problem rows
			var rows [][]string
			for _, row := range r.Rows {
				if row[0] != "OK" {
					rows = append(rows, row)
				}
			}
			r.Rows, r.colorRows = rows, nil
		}
	case check != "":
		want, code := second("--check FILE HASH")
		if code != 0 {
			return code
		}
		r, err = runCheck(ctx, cleanPath(check), want, show)
	case compare != "":
		b, code := second("--compare A B")
		if code != 0 {
			return code
		}
		r, err = runCompare(ctx, cleanPath(compare), cleanPath(b), show)
	case dirdiff != "":
		b, code := second("--dirdiff A B")
		if code != 0 {
			return code
		}
		r, err = runDirDiff(ctx, cleanPath(dirdiff), cleanPath(b), show)
	case dupes != "":
		r, err = runDupes(ctx, cleanPath(dupes), minSize, show)
	case identify != "":
		r, err = runIdentify(identify)
	case bench:
		r, err = runSpeed(ctx, show)
	case len(pos) > 0:
		// sha256sum-compatible output
		code := 0
		if jsonOut || saveFile != "" {
			var rows [][]string
			r = newReport("Hash Files", strings.Join(pos, ", "))
			r.Add("Algorithm", a.tag)
			for _, p := range pos {
				sums, n, err := hashFile(ctx, cleanPath(p), []*algo{a}, nil)
				if err != nil {
					r.exitCode = 1
					rows = append(rows, []string{"ERROR", p, err.Error()})
					continue
				}
				rows = append(rows, []string{sums[a.name], p, humanBytes(float64(n))})
			}
			r.SetTable([]string{"Digest", "File", "Size"}, rows)
			return cliFinish(r, nil, jsonOut, saveFile)
		}
		for _, p := range pos {
			sums, _, err := hashFile(ctx, cleanPath(p), []*algo{a}, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %s: %v\n", appName, p, err)
				code = 1
				continue
			}
			name, esc := gnuEscape(p)
			if esc {
				fmt.Print("\\")
			}
			fmt.Printf("%s  %s\n", sums[a.name], name)
		}
		return code
	default:
		return cliFail("no action selected")
	}
	return cliFinish(r, err, jsonOut, saveFile)
}

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }
