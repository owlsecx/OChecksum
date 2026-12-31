package main

import (
	"context"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ctxReader struct {
	ctx  context.Context
	r    io.Reader
	prog *progressTracker
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	if c.prog != nil {
		c.prog.done.Add(int64(n))
	}
	return n, err
}

// hashReader computes several digests in one pass.
func hashReader(ctx context.Context, r io.Reader, list []*algo, prog *progressTracker) (map[string]string, int64, error) {
	hs := make([]hash.Hash, len(list))
	ws := make([]io.Writer, len(list))
	for i, a := range list {
		hs[i] = a.new()
		ws[i] = hs[i]
	}
	buf := make([]byte, 1<<20)
	n, err := io.CopyBuffer(io.MultiWriter(ws...), &ctxReader{ctx, r, prog}, buf)
	if err != nil {
		return nil, n, err
	}
	out := make(map[string]string, len(list))
	for i, a := range list {
		out[a.name] = fmtHex(hs[i].Sum(nil), a)
	}
	return out, n, nil
}

func hashFile(ctx context.Context, path string, list []*algo, prog *progressTracker) (map[string]string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if st.IsDir() {
		return nil, 0, fmt.Errorf("%s is a directory", path)
	}
	return hashReader(ctx, f, list, prog)
}

type fileEntry struct {
	path, rel string
	id        [2]uint64 // device and inode
	size      int64
	mod       time.Time
}

func excluded(name string) bool {
	if !CFG.Hidden && strings.HasPrefix(name, ".") && name != "." && name != ".." {
		return true
	}
	for _, p := range CFG.Exclude {
		if name == p {
			return true
		}
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

// leftOut collects what the walks of this run passed over on purpose.
var leftOut []string

func leftText(left map[string]int) []string {
	var out []string
	for name, n := range left {
		out = append(out, fmt.Sprintf("%s × %d", name, n))
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = append(out[:8], fmt.Sprintf("… %d more", len(left)-8))
	}
	return out
}

func inodeOf(info os.FileInfo) [2]uint64 {
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return [2]uint64{uint64(s.Dev), s.Ino}
	}
	return [2]uint64{}
}

// walkNotes says in the report what was left out and what could not be read;
// unreadable entries make the exit status 1.
func walkNotes(r *Report, problems []string, res ...[]hashResult) int {
	if len(leftOut) > 0 {
		r.Note("Left out (exclude patterns, hidden files, links): " + strings.Join(leftOut, ", "))
	}
	leftOut = nil
	for _, list := range res {
		for _, h := range list {
			if h.err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", h.rel, h.err))
			}
		}
	}
	for i, p := range problems {
		if i >= 5 {
			r.Note(fmt.Sprintf("… and %d more.", len(problems)-5))
			break
		}
		r.Note("Could not be read: " + p)
	}
	if len(problems) > 0 && r.exitCode == 0 {
		r.exitCode = 1
	}
	return len(problems)
}

// walkTree lists regular files under root (sorted), honouring exclude rules.
func walkTree(ctx context.Context, root string, include string) ([]fileEntry, []string, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, nil, err
	}
	if !st.IsDir() {
		return []fileEntry{{path: root, rel: filepath.Base(root), size: st.Size(), mod: st.ModTime()}}, nil, nil
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real // a link to a folder means the folder
	}
	var files []fileEntry
	var problems []string
	left := map[string]int{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", p, err))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p != root && excluded(d.Name()) {
			left[d.Name()]++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			left["symbolic links"]++
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if include != "" {
			if ok, _ := filepath.Match(include, d.Name()); !ok {
				return nil
			}
		}
		info, err := d.Info()
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		files = append(files, fileEntry{path: p, rel: filepath.ToSlash(rel), size: info.Size(), mod: info.ModTime(), id: inodeOf(info)})
		return nil
	})
	leftOut = append(leftOut, leftText(left)...)
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	return files, problems, err
}

type hashResult struct {
	fileEntry
	sums map[string]string
	err  error
}

// hashMany hashes files in parallel with one shared progress line.
func hashMany(ctx context.Context, files []fileEntry, list []*algo, show bool) ([]hashResult, time.Duration) {
	var total int64
	for _, f := range files {
		total += f.size
	}
	prog := startProgress("files", total, int64(len(files)), show)
	results := make([]hashResult, len(files))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < CFG.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				sums, _, err := hashFile(ctx, files[i].path, list, prog)
				results[i] = hashResult{files[i], sums, err}
				prog.items.Add(1)
			}
		}()
	}
	for i := range files {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results, prog.Stop()
}

func runHashFile(ctx context.Context, path string, list []*algo, show bool) (*Report, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory — use the directory hash", path)
	}
	prog := startProgress(filepath.Base(path), st.Size(), 0, show)
	sums, n, err := hashFile(ctx, path, list, prog)
	el := prog.Stop()
	if err != nil {
		return nil, err
	}
	r := newReport("Hash File", path)
	r.Add("Size", humanBytes(float64(n))+"  ("+groupDigits(n)+" bytes)")
	r.Add("Modified", st.ModTime().Format("2006-01-02 15:04:05"))
	if el > 50*time.Millisecond {
		r.Add("Speed", fmt.Sprintf("%s/s  (%s)", humanBytes(float64(n)/el.Seconds()), fmtDur(el)))
	}
	var rows [][]string
	var body strings.Builder
	for _, a := range list {
		rows = append(rows, []string{a.tag, sums[a.name]})
		fmt.Fprintf(&body, "%s (%s) = %s\n", a.tag, filepath.Base(path), sums[a.name])
	}
	r.SetTable([]string{"Algorithm", "Digest"}, rows)
	if len(list) == 1 {
		r.AddHL(list[0].tag, sums[list[0].name])
		r.Copy = sums[list[0].name]
	} else {
		r.Copy = body.String()
	}
	return r, nil
}

func runHashText(text string, list []*algo) *Report {
	r := newReport("Hash Text", trunc(strings.ReplaceAll(text, "\n", "⏎"), 60))
	r.Add("Length", fmt.Sprintf("%s bytes (UTF-8)", groupDigits(int64(len(text)))))
	var rows [][]string
	var body strings.Builder
	for _, a := range list {
		h := a.new()
		h.Write([]byte(text))
		s := fmtHex(h.Sum(nil), a)
		rows = append(rows, []string{a.tag, s})
		fmt.Fprintf(&body, "%s = %s\n", a.tag, s)
	}
	r.SetTable([]string{"Algorithm", "Digest"}, rows)
	r.Copy = body.String()
	if len(list) == 1 {
		r.Copy = strings.TrimSpace(strings.SplitN(body.String(), "= ", 2)[1])
	}
	return r
}

func runHashTree(ctx context.Context, root string, a *algo, include string, show bool) (*Report, []hashResult, error) {
	files, problems, err := walkTree(ctx, root, include)
	if err != nil {
		return nil, nil, err
	}
	if len(files) == 0 {
		return nil, nil, errors.New("no files found (check exclude patterns / hidden-file setting)")
	}
	res, el := hashMany(ctx, files, []*algo{a}, show)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	r := newReport("Hash Directory", root)
	var total int64
	var rows [][]string
	var body strings.Builder
	failed := 0
	for _, h := range res {
		total += h.size
		if h.err != nil {
			failed++
			rows = append(rows, []string{color("ERROR", cRed), h.rel, humanBytes(float64(h.size))})
			continue
		}
		fmt.Fprintf(&body, "%s  %s\n", h.sums[a.name], h.rel)
		rows = append(rows, []string{h.sums[a.name], h.rel, humanBytes(float64(h.size))})
	}
	r.AddHL("Files", groupDigits(int64(len(res))))
	r.Add("Algorithm", a.tag)
	r.Add("Total size", humanBytes(float64(total)))
	r.Add("Time", fmt.Sprintf("%s  (%s/s, %d workers)", fmtDur(el), humanBytes(float64(total)/math.Max(el.Seconds(), 1e-9)), CFG.Workers))
	if failed > 0 {
		r.AddRaw("Unreadable", strconv.Itoa(failed), float64(failed), "", false)
	}
	r.SetLong([]string{"Digest", "Path", "Size"}, rows, 500)
	walkNotes(r, problems, res)
	r.Copy = body.String()
	return r, res, nil
}
