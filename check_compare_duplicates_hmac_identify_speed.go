package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

func cleanHash(s string) string {
	s = strings.TrimSpace(s)
	if f := strings.Fields(s); len(f) > 0 {
		s = f[0] // accept a pasted "hash  filename" line
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

func runCheck(ctx context.Context, path, expected string, show bool) (*Report, error) {
	want := cleanHash(expected)
	if _, err := hex.DecodeString(want); err != nil || len(want) < 8 {
		return nil, errors.New("expected hash must be hex (8–128 digits)")
	}
	var cands []*algo
	for _, a := range algos {
		if a.hexLen == len(want) {
			cands = append(cands, a)
		}
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("no supported algorithm produces %d hex digits", len(want))
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	prog := startProgress(filepath.Base(path), st.Size(), 0, show)
	sums, _, err := hashFile(ctx, path, cands, prog)
	prog.Stop()
	if err != nil {
		return nil, err
	}
	r := newReport("Check File Hash", path)
	r.Add("Expected", want)
	var tried []string
	match := ""
	for _, a := range cands {
		tried = append(tried, a.tag)
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(sums[a.name])), []byte(want)) == 1 {
			match = a.tag
		}
	}
	r.Add("Algorithms tried", strings.Join(tried, ", "))
	if match != "" {
		r.AddHL("Result", "MATCH ✔  ("+match+")")
	} else {
		r.AddHL("Result", color("NO MATCH ✘", cRed+cBold))
		for _, a := range cands {
			r.Add(a.tag+" of file", sums[a.name])
		}
		r.Note("The file differs from the one the hash was made for — or the hash uses another algorithm.")
		r.exitCode = 1
	}
	return r, nil
}

func firstDiff(ctx context.Context, a, b string) (int64, bool, error) {
	fa, err := os.Open(a)
	if err != nil {
		return 0, false, err
	}
	defer fa.Close()
	fb, err := os.Open(b)
	if err != nil {
		return 0, false, err
	}
	defer fb.Close()
	ra, rb := bufio.NewReaderSize(fa, 1<<20), bufio.NewReaderSize(fb, 1<<20)
	var off int64
	for {
		if off%(64<<20) == 0 && ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		x, ea := ra.ReadByte()
		y, eb := rb.ReadByte()
		if ea == io.EOF && eb == io.EOF {
			return 0, true, nil
		}
		if ea != nil || eb != nil || x != y {
			return off, false, nil
		}
		off++
	}
}

func runCompare(ctx context.Context, a, b string, show bool) (*Report, error) {
	list := mainAlgos()
	sa, na, err := hashFile(ctx, a, list, nil)
	if err != nil {
		return nil, err
	}
	sb, nb, err := hashFile(ctx, b, list, nil)
	if err != nil {
		return nil, err
	}
	r := newReport("Compare Files", a+" ↔ "+b)
	var rows [][]string
	same := true
	for _, al := range list {
		ok := sa[al.name] == sb[al.name]
		same = same && ok
		mark := color("✔", cGreen)
		if !ok {
			mark = color("✘", cRed)
		}
		rows = append(rows, []string{al.tag, sa[al.name], sb[al.name], mark})
	}
	rows = append(rows, []string{"Size", groupDigits(na), groupDigits(nb), map[bool]string{true: color("✔", cGreen), false: color("✘", cRed)}[na == nb]})
	r.Add("Size A", groupDigits(na)+" bytes")
	r.Add("Size B", groupDigits(nb)+" bytes")
	if same && na == nb {
		r.AddHL("Result", "IDENTICAL")
	} else {
		r.AddHL("Result", color("DIFFERENT", cRed+cBold))
		if off, _, err := firstDiff(ctx, a, b); err == nil {
			r.Add("First difference", fmt.Sprintf("byte %s (0x%x)", groupDigits(off), off))
		}
		r.exitCode = 1
	}
	r.SetTable([]string{"Algorithm", "File A", "File B", "Match"}, rows)
	r.colorRows = nil
	for _, row := range rows { // the screen shows the start of a digest, a report all of it
		r.colorRows = append(r.colorRows, []string{row[0], trunc(row[1], 34), trunc(row[2], 34), row[3]})
	}
	return r, nil
}

func runDirDiff(ctx context.Context, dirA, dirB string, show bool) (*Report, error) {
	a := findAlgo("sha256")
	filesA, probA, err := walkTree(ctx, dirA, "")
	if err != nil {
		return nil, err
	}
	filesB, probB, err := walkTree(ctx, dirB, "")
	if err != nil {
		return nil, err
	}
	if show {
		infoMsg(fmt.Sprintf("Hashing %d + %d files…", len(filesA), len(filesB)))
	}
	resA, _ := hashMany(ctx, filesA, []*algo{a}, show)
	resB, _ := hashMany(ctx, filesB, []*algo{a}, show)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	mapA, mapB := map[string]string{}, map[string]string{}
	unreadable := map[string]bool{} // on one side: nothing can be said about the file
	for _, h := range append(append([]hashResult{}, resA...), resB...) {
		if h.err != nil {
			unreadable[h.rel] = true
		}
	}
	for _, h := range resA {
		if h.err == nil && !unreadable[h.rel] {
			mapA[h.rel] = h.sums[a.name]
		}
	}
	for _, h := range resB {
		if h.err == nil && !unreadable[h.rel] {
			mapB[h.rel] = h.sums[a.name]
		}
	}
	byHashA := map[string][]string{}
	for p, h := range mapA {
		byHashA[h] = append(byHashA[h], p)
	}
	var same, modified, added, removed, renamed int
	var rows [][]string
	renamedFrom := map[string]bool{}
	var paths []string
	for p := range mapB {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		hb := mapB[p]
		if ha, ok := mapA[p]; ok {
			if ha == hb {
				same++
			} else {
				modified++
				rows = append(rows, []string{color("MODIFIED", cOrange), p, ""})
			}
			continue
		}
		if olds, ok := byHashA[hb]; ok {
			sort.Strings(olds)
			for _, o := range olds {
				if _, still := mapB[o]; !still && !renamedFrom[o] {
					renamedFrom[o] = true
					renamed++
					rows = append(rows, []string{color("RENAMED", cCyan), p, "from " + o})
					goto next
				}
			}
		}
		added++
		rows = append(rows, []string{color("ADDED", cGreen), p, "only in B"})
	next:
	}
	var gone []string
	for p := range mapA {
		if _, ok := mapB[p]; !ok && !renamedFrom[p] {
			gone = append(gone, p)
		}
	}
	sort.Strings(gone)
	for _, p := range gone {
		removed++
		rows = append(rows, []string{color("REMOVED", cRed), p, "only in A"})
	}
	r := newReport("Compare Directories", dirA+" ↔ "+dirB)
	r.Add("Files in A", groupDigits(int64(len(mapA))))
	r.Add("Files in B", groupDigits(int64(len(mapB))))
	r.AddRaw("Identical", groupDigits(int64(same)), float64(same), "", false)
	r.AddRaw("Modified", groupDigits(int64(modified)), float64(modified), "", false)
	r.AddRaw("Added", groupDigits(int64(added)), float64(added), "", false)
	r.AddRaw("Removed", groupDigits(int64(removed)), float64(removed), "", false)
	r.AddRaw("Renamed / moved", groupDigits(int64(renamed)), float64(renamed), "", false)
	unread := walkNotes(r, append(probA, probB...), resA, resB)
	if modified+added+removed+renamed == 0 && unread > 0 {
		r.AddHL("Result", color(fmt.Sprintf("NOT COMPLETE — %d could not be read", unread), cRed+cBold))
	} else if modified+added+removed+renamed == 0 {
		r.AddHL("Result", "DIRECTORIES MATCH")
	} else {
		r.AddHL("Result", fmt.Sprintf("%d difference(s)", modified+added+removed+renamed))
		r.exitCode = 1
	}
	if len(rows) > 0 {
		r.SetTable([]string{"Change", "Path", "Detail"}, rows)
	}
	return r, nil
}

func runDupes(ctx context.Context, root string, minSize int64, show bool) (*Report, error) {
	files, problems, err := walkTree(ctx, root, "")
	if err != nil {
		return nil, err
	}
	bySize := map[int64][]fileEntry{}
	for _, f := range files {
		if f.size >= minSize && f.size > 0 {
			bySize[f.size] = append(bySize[f.size], f)
		}
	}
	var cands []fileEntry
	for _, g := range bySize {
		if len(g) > 1 {
			cands = append(cands, g...)
		}
	}
	a := findAlgo("sha256")
	res, el := hashMany(ctx, cands, []*algo{a}, show)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	groups := map[string][]hashResult{}
	for _, h := range res {
		if h.err == nil {
			key := fmt.Sprintf("%d:%s", h.size, h.sums[a.name])
			groups[key] = append(groups[key], h)
		}
	}
	type grp struct {
		size  int64
		hash  string
		files []hashResult
	}
	var list []grp
	var wasted int64
	dupFiles := 0
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		sort.Slice(g, func(i, j int) bool { return g[i].rel < g[j].rel })
		list = append(list, grp{g[0].size, g[0].sums[a.name], g})
		real := map[[2]uint64]bool{} // hard links share their space
		for _, f := range g {
			real[f.id] = true
		}
		wasted += g[0].size * int64(len(real)-1)
		dupFiles += len(real) - 1
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].size*int64(len(list[i].files)) > list[j].size*int64(len(list[j].files))
	})
	r := newReport("Find Duplicates", root)
	r.Add("Files scanned", groupDigits(int64(len(files))))
	r.Add("Hashed (same size)", groupDigits(int64(len(cands)))+"  in "+fmtDur(el))
	r.AddRaw("Duplicate groups", groupDigits(int64(len(list))), float64(len(list)), "", true)
	r.AddRaw("Redundant copies", groupDigits(int64(dupFiles)), float64(dupFiles), "", false)
	r.AddRaw("Wasted space", humanBytes(float64(wasted)), float64(wasted), "bytes", true)
	var rows [][]string
	var body strings.Builder
	for i, g := range list {
		fmt.Fprintf(&body, "# %s × %d  %s\n", humanBytes(float64(g.size)), len(g.files), g.hash)
		for j, f := range g.files {
			fmt.Fprintf(&body, "  %s\n", f.rel)
			label, note := "", ""
			if j == 0 {
				label = fmt.Sprintf("%d · %s × %d", i+1, humanBytes(float64(g.size)), len(g.files))
			}
			for _, before := range g.files[:j] {
				if before.id == f.id {
					note = "hard link of " + before.rel
					break
				}
			}
			rows = append(rows, []string{label, f.rel, note})
		}
	}
	if len(rows) > 0 {
		r.SetLong([]string{"Group", "File", "Note"}, rows, 200)
	} else {
		r.Note("No duplicate files found.")
	}
	walkNotes(r, problems, res)
	r.Body = ""
	r.Copy = body.String()
	return r, nil
}

func runHMAC(ctx context.Context, path, text string, key []byte, a *algo) (*Report, error) {
	if len(key) == 0 {
		return nil, errors.New("HMAC needs a key")
	}
	if !a.crypto {
		return nil, fmt.Errorf("%s is not a cryptographic hash — choose SHA-256 or similar", a.tag)
	}
	m := hmac.New(a.new, key)
	target := "text"
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if _, err := io.Copy(m, &ctxReader{ctx: ctx, r: f}); err != nil {
			return nil, err
		}
		target = path
	} else {
		m.Write([]byte(text))
	}
	sum := m.Sum(nil)
	r := newReport("HMAC-"+a.tag, target)
	r.Add("Key length", fmt.Sprintf("%d bytes", len(key)))
	r.AddHL("HMAC (hex)", fmtHex(sum, a))
	r.Add("HMAC (base64)", base64.StdEncoding.EncodeToString(sum))
	r.Copy = fmtHex(sum, a)
	return r, nil
}

func parseKey(s string) ([]byte, error) {
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "hex:") || strings.HasPrefix(low, "0x") {
		t := s[strings.Index(s, ":")+1:]
		if strings.HasPrefix(low, "0x") {
			t = s[2:]
		}
		b, err := hex.DecodeString(strings.ReplaceAll(t, " ", ""))
		if err != nil {
			return nil, fmt.Errorf("the key says it is hexadecimal but is not: %v", err)
		}
		return b, nil
	}
	return []byte(s), nil
}

var identifyRules = []struct {
	re    *regexp.Regexp
	names string
}{
	{regexp.MustCompile(`^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$`), "bcrypt"},
	{regexp.MustCompile(`^\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$`), "MD5-crypt (Unix $1$)"},
	{regexp.MustCompile(`^\$apr1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$`), "Apache APR1-MD5"},
	{regexp.MustCompile(`^\$5\$(rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}$`), "SHA-256-crypt (Unix $5$)"},
	{regexp.MustCompile(`^\$6\$(rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{86}$`), "SHA-512-crypt (Unix $6$)"},
	{regexp.MustCompile(`^\$y\$`), "yescrypt (Unix $y$)"},
	{regexp.MustCompile(`^\$argon2(id|i|d)\$`), "Argon2"},
	{regexp.MustCompile(`^\$scrypt\$|^\$7\$`), "scrypt"},
	{regexp.MustCompile(`^pbkdf2[_-]sha\d+\$`), "PBKDF2 (Django style)"},
	{regexp.MustCompile(`^\{SSHA\}`), "LDAP salted SHA-1"},
	{regexp.MustCompile(`^\{SHA\}`), "LDAP SHA-1 (base64)"},
	{regexp.MustCompile(`^\*[0-9A-F]{40}$`), "MySQL 4.1+ (SHA-1 of SHA-1)"},
	{regexp.MustCompile(`^sha(256|384|512)-[A-Za-z0-9+/]+=*$`), "Subresource Integrity (SRI) digest"},
	{regexp.MustCompile(`^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$`), "LM:NTLM pair (pwdump)"},
}

var hexNames = map[int]string{
	8:   "CRC-32, CRC-32C, Adler-32, FNV-1a-32",
	16:  "CRC-64, FNV-1a-64, MySQL 3.2.3 (old_password)",
	32:  "MD5, NTLM, MD4, FNV-1a-128, LM (half)",
	40:  "SHA-1, RIPEMD-160",
	56:  "SHA-224, SHA3-224, SHA-512/224",
	64:  "SHA-256, SHA3-256, SHA-512/256, BLAKE2s-256, Keccak-256",
	96:  "SHA-384, SHA3-384",
	128: "SHA-512, SHA3-512, BLAKE2b-512, Whirlpool",
}

func runIdentify(input string) (*Report, error) {
	h := strings.TrimSpace(input)
	if h == "" {
		return nil, errors.New("empty input")
	}
	r := newReport("Identify Hash", trunc(h, 60))
	var found []string
	for _, rule := range identifyRules {
		if rule.re.MatchString(h) {
			found = append(found, rule.names)
		}
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(h, "0x"), "0X")
	if _, err := hex.DecodeString(clean); err == nil {
		if n, ok := hexNames[len(clean)]; ok {
			found = append(found, n)
		}
		r.Add("Encoding", fmt.Sprintf("hex, %d digits = %d bits", len(clean), len(clean)*4))
	} else if b, err := base64.StdEncoding.DecodeString(h); err == nil && len(found) == 0 {
		r.Add("Encoding", fmt.Sprintf("base64 → %d bytes = %d bits", len(b), len(b)*8))
		if n, ok := hexNames[len(b)*2]; ok {
			found = append(found, n+" (base64-encoded)")
		}
	}
	r.Add("Length", fmt.Sprintf("%d characters", len(h)))
	if len(found) == 0 {
		r.AddHL("Best guess", "unknown format")
		r.Note("Not a recognised hash shape. Hashes cannot be decoded — only re-computed and compared.")
		return r, nil
	}
	r.AddHL("Best guess", found[0])
	if len(found) > 1 {
		r.Add("Also possible", strings.Join(found[1:], " · "))
	}
	r.Note("Identification is by format only — the same length fits several algorithms.")
	return r, nil
}

func runSpeed(ctx context.Context, show bool) (*Report, error) {
	data := make([]byte, 32<<20)
	for i := range data {
		data[i] = byte(i*131 + i>>7)
	}
	r := newReport("Algorithm Speed", fmt.Sprintf("%d CPU core(s)", runtime.NumCPU()))
	type sp struct {
		a    *algo
		rate float64
	}
	var res []sp
	for i, a := range algos {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rate, _ := withSpinner(fmt.Sprintf("[%d/%d] %s", i+1, len(algos), a.tag), func() (float64, error) {
			h := a.new()
			start := time.Now()
			n := 0
			for time.Since(start) < 250*time.Millisecond {
				h.Reset()
				h.Write(data[:4<<20])
				h.Sum(nil)
				n++
			}
			return float64(n) * float64(4<<20) / time.Since(start).Seconds(), nil
		})
		res = append(res, sp{a, rate})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].rate > res[j].rate })
	peak := res[0].rate
	var rows [][]string
	for _, s := range res {
		kind := "checksum"
		if s.a.crypto {
			kind = "cryptographic"
		}
		rows = append(rows, []string{s.a.tag, kind, humanBytes(s.rate) + "/s", hbar(s.rate/peak, 24, cGreen)})
	}
	fastestCrypto := ""
	for _, s := range res {
		if s.a.crypto && s.a.name != "md5" && s.a.name != "sha1" {
			fastestCrypto = s.a.tag
			break
		}
	}
	r.AddHL("Fastest overall", res[0].a.tag+"  "+humanBytes(res[0].rate)+"/s")
	r.AddHL("Fastest secure", fastestCrypto)
	r.SetTable([]string{"Algorithm", "Type", "Speed", ""}, rows)
	r.Note("MD5 and SHA-1 are broken for security — use them only to detect accidental corruption.")
	return r, nil
}
