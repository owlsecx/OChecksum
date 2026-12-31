package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

func chooseAlgo(prompt string, allowAll bool) *algo {
	section("Algorithm")
	var opts [][2]string
	if allowAll {
		opts = append(opts, [2]string{"0", "ALL algorithms"})
	}
	for i, a := range algos {
		d := a.tag
		if a.name == CFG.Algo {
			d += color("  (default)", cDim)
		}
		opts = append(opts, [2]string{strconv.Itoa(i + 1), d})
	}
	// compact two-column listing
	for i := 0; i < len(opts); i += 2 {
		left := fmt.Sprintf("  %s  %s", color("["+opts[i][0]+"]", cGreen), color(padRight(opts[i][1], 24), cWhite))
		right := ""
		if i+1 < len(opts) {
			right = fmt.Sprintf("%s  %s", color("["+opts[i+1][0]+"]", cGreen), color(opts[i+1][1], cWhite))
		}
		fmt.Println(padRight(left, 36) + right)
	}
	fmt.Println()
	for {
		ch := strings.ToLower(askDefault(prompt, "default"))
		if ch == "default" || ch == "" {
			return findAlgo(CFG.Algo)
		}
		if ch == "0" && allowAll {
			return nil
		}
		if a := findAlgo(ch); a != nil {
			return a
		}
		if i, err := strconv.Atoi(ch); err == nil && i >= 1 && i <= len(algos) {
			return algos[i-1]
		}
		errMsg("Invalid choice.")
	}
}

func moduleHashFile(ctx context.Context) {
	printHeader("Hash a File")
	section("Input")
	path := askFile("File path")
	a := chooseAlgo("Algorithm # or name (0 = all)", true)
	list := algos
	if a != nil {
		list = []*algo{a}
	}
	r, err := runHashFile(ctx, path, list, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleHashText(ctx context.Context) {
	printHeader("Hash Text")
	section("Input")
	text := askMultiline("Type/paste text (lines are joined with \\n)")
	a := chooseAlgo("Algorithm # or name (0 = all)", true)
	list := algos
	if a != nil {
		list = []*algo{a}
	}
	finishReport(runHashText(text, list))
}

func moduleHashTree(ctx context.Context) {
	printHeader("Hash a Directory")
	section("Input")
	root := askDir("Directory", "")
	include := ask("Only names matching glob (e.g. *.iso, Enter = all)")
	a := chooseAlgo("Algorithm # or name", false)
	r, _, err := runHashTree(ctx, root, a, include, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCreate(ctx context.Context) {
	printHeader("Create Manifest")
	section("Input")
	root := askDir("Directory to hash", "")
	include := ask("Only names matching glob (Enter = all)")
	section("Format")
	f := map[string]string{"1": "gnu", "2": "bsd", "3": "sfv", "4": "json"}[menuChoice([][2]string{
		{"1", "GNU  —  hash  file   (sha256sum -c compatible)"},
		{"2", "BSD  —  SHA256 (file) = hash"},
		{"3", "SFV  —  file CRC32"},
		{"4", "JSON —  with sizes and metadata"},
	}, "Choose")]
	a := findAlgo("crc32")
	if f != "sfv" {
		a = chooseAlgo("Algorithm # or name", false)
	}
	r, content, err := runCreateManifest(ctx, root, a, f, include, filepath.Join(root, defaultManifestName(a, f)), true)
	if !handleErr(err) {
		return
	}
	r.Print()
	r.SkipPrint = true
	section("Save manifest")
	hintMsg("Save it inside the directory to verify later with relative paths.")
	if p := saveToLocation([]byte(content), defaultManifestName(a, f)); p != "" {
		r.Add("Saved to", p)
		if f == "gnu" {
			hintMsg(fmt.Sprintf("Check with:  cd %s && %ssum -c %s", root, strings.ReplaceAll(a.name, "-", ""), filepath.Base(p)))
		}
	}
	finishReport(r)
}

func moduleVerify(ctx context.Context) {
	printHeader("Verify Manifest")
	hintMsg("Understands GNU (*sum), BSD tagged, SFV and OChecksum JSON manifests.")
	section("Input")
	man := askFile("Manifest file")
	base := askDir("Base directory for relative paths", filepath.Dir(man))
	findNew := askYN("Also list files that are NOT in the manifest?", false)
	r, err := runVerify(ctx, man, base, nil, findNew, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCheck(ctx context.Context) {
	printHeader("Check a File Against a Hash")
	hintMsg("Paste the hash from a download page — the algorithm is found from its length.")
	section("Input")
	path := askFile("File path")
	want := askRequired("Expected hash")
	r, err := runCheck(ctx, path, want, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCompare(ctx context.Context) {
	printHeader("Compare Two Files")
	section("Input")
	r, err := runCompare(ctx, askFile("File A"), askFile("File B"), true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleDirDiff(ctx context.Context) {
	printHeader("Compare Two Directories")
	section("Input")
	a := askDir("Directory A (original)", "")
	b := askDir("Directory B (changed)", "")
	r, err := runDirDiff(ctx, a, b, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleDupes(ctx context.Context) {
	printHeader("Find Duplicate Files")
	section("Input")
	root := askDir("Directory", "")
	minKB := askInt("Ignore files smaller than (KiB)", 1, 0, 1<<30)
	r, err := runDupes(ctx, root, int64(minKB)<<10, true)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleHMAC(ctx context.Context) {
	printHeader("HMAC — keyed hash")
	section("Input")
	src := menuChoice([][2]string{{"1", "Text"}, {"2", "File"}}, "Message source")
	path, text := "", ""
	if src == "2" {
		path = askFile("File path")
	} else {
		text = askRaw("Message text")
	}
	key, err := parseKey(askRequired("Key (text, or hex:… / 0x…)"))
	if !handleErr(err) {
		return
	}
	var a *algo
	for a == nil || !a.crypto {
		a = chooseAlgo("Algorithm # or name", false)
		if !a.crypto {
			errMsg(a.tag + " is a checksum, not a cryptographic hash.")
		}
	}
	r, err := runHMAC(ctx, path, text, key, a)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleIdentify(ctx context.Context) {
	printHeader("Identify a Hash")
	section("Input")
	r, err := runIdentify(askRequired("Hash"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleSpeed(ctx context.Context) {
	printHeader("Algorithm Speed")
	r, err := runSpeed(ctx, true)
	if handleErr(err) {
		finishReport(r)
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Hash a File", "All 20 algorithms or one", moduleHashFile},
		{"2", cGreen, "Hash Text", "Digest of typed / pasted text", moduleHashText},
		{"3", cGreen, "Hash a Directory", "Parallel, with progress and filters", moduleHashTree},
		{"4", cCyan, "Create Manifest", "GNU *sum, BSD, SFV or JSON", moduleCreate},
		{"5", cCyan, "Verify Manifest", "Auto-detect format, find new files", moduleVerify},
		{"6", cCyan, "Check Against Hash", "Paste a download hash and verify", moduleCheck},
		{"7", cMagenta, "Compare Two Files", "All digests + first differing byte", moduleCompare},
		{"8", cMagenta, "Compare Directories", "Modified / added / removed / renamed", moduleDirDiff},
		{"9", cMagenta, "Find Duplicates", "Identical files and wasted space", moduleDupes},
		{"A", cOrange, "HMAC", "Keyed hash of text or a file", moduleHMAC},
		{"B", cOrange, "Identify Hash", "Guess the algorithm of a hash string", moduleIdentify},
		{"C", cOrange, "Algorithm Speed", "Benchmark every algorithm", moduleSpeed},
		{"S", cYellow, "Settings", "Algorithm, workers, filters", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("ALGORITHMS")
	var names []string
	for _, a := range algos {
		names = append(names, a.name)
	}
	h.Rows(strings.Join(names[:10], ", "), strings.Join(names[10:], ", "),
		"MD5 / SHA-1 / CRC detect accidents only — use SHA-256+ for security")
	h.End()
	h.Hdr("MANIFEST FORMATS")
	h.Rows("GNU : 3a7bd3e2…  path/file        (sha256sum -c, md5sum -c)",
		"BSD : SHA256 (path/file) = 3a7bd3e2…",
		"SFV : path/file 1A2B3C4D          (CRC32)",
		"JSON: {\"algorithm\": …, \"files\": [{\"path\", \"size\", \"hash\"}]}")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OChecksum file.iso                 (prints 'hash  file' like sha256sum)",
		"OChecksum -a sha512 *.tar.gz       OChecksum --all file.iso",
		"OChecksum --create ./dir -o ./dir/SHA256SUMS [--format bsd]",
		"OChecksum --verify ./dir/SHA256SUMS [--new]   (exit 1 on problems)",
		"OChecksum --check file.iso 3a7bd3e2…   OChecksum --compare a b",
		"OChecksum --dirdiff old/ new/      OChecksum --dupes ~/Downloads",
		"OChecksum --text 'hello' --all     OChecksum --identify '$2b$12$…'",
		"OChecksum --hmac file --key secret -a sha256   OChecksum --bench")
	h.End()
}
