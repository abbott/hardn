package host

import (
	"context"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// PlannedFile is a file as a plan leaves it: Data with its mode and owner,
// or, with Gone, no file.
type PlannedFile struct {
	Data     []byte
	Gone     bool
	Mode     fs.FileMode // the permission bits
	UID, GID int
}

// WithPlanned is sys read as a plan leaves it: ReadFile, ReadFileNoFollow,
// Stat, Lstat and ReadDir see files, by absolute path, in place of the ones
// on the host. Everything else is sys's, so a command it runs reads the host
// as it is. It is for a check that must hold once a plan is applied, such as
// who could still log in. files must not change while it is used.
func WithPlanned(sys System, files map[string]PlannedFile) System {
	if len(files) == 0 {
		return sys
	}
	return planned{sys, files}
}

// Unplanned is the host under sys, without the files WithPlanned shows: for a
// check whose commands are given the paths it reads, since a file the plan
// makes isn't there for them yet.
func Unplanned(sys System) System {
	for {
		p, ok := sys.(planned)
		if !ok {
			return sys
		}
		sys = p.System
	}
}

type planned struct {
	System
	files map[string]PlannedFile
}

func (p planned) stat(op, name string) (fs.FileInfo, bool, error) {
	f, ok := p.files[name]
	switch {
	case !ok:
		return nil, false, nil
	case f.Gone:
		return nil, true, pathErr(op, name, fs.ErrNotExist)
	}
	return plannedInfo{path.Base(name), f}, true, nil
}

func (p planned) ReadFile(ctx context.Context, name string) ([]byte, error) {
	if _, ok, err := p.stat("open", name); ok {
		return slices.Clone(p.files[name].Data), err
	}
	return p.System.ReadFile(ctx, name)
}

func (p planned) ReadFileNoFollow(ctx context.Context, name string) ([]byte, fs.FileInfo, error) {
	if fi, ok, err := p.stat("open", name); ok {
		return slices.Clone(p.files[name].Data), fi, err
	}
	return p.System.ReadFileNoFollow(ctx, name)
}

func (p planned) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if fi, ok, err := p.stat("stat", name); ok {
		return fi, err
	}
	return p.System.Stat(ctx, name)
}

func (p planned) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	if fi, ok, err := p.stat("lstat", name); ok {
		return fi, err
	}
	return p.System.Lstat(ctx, name)
}

func (p planned) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	es, err := p.System.ReadDir(ctx, name)
	if err != nil {
		return es, err
	}
	es = slices.DeleteFunc(slices.Clone(es), func(e fs.DirEntry) bool {
		_, ok := p.files[path.Join(name, e.Name())]
		return ok
	})
	for file, f := range p.files {
		if path.Dir(file) == path.Clean(name) && !f.Gone {
			es = append(es, fs.FileInfoToDirEntry(plannedInfo{path.Base(file), f}))
		}
	}
	slices.SortFunc(es, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return es, nil
}

// plannedInfo is a PlannedFile's FileInfo, a regular file's.
type plannedInfo struct {
	name string
	f    PlannedFile
}

func (i plannedInfo) Name() string       { return i.name }
func (i plannedInfo) Size() int64        { return int64(len(i.f.Data)) }
func (i plannedInfo) Mode() fs.FileMode  { return i.f.Mode.Perm() }
func (i plannedInfo) ModTime() time.Time { return time.Time{} }
func (i plannedInfo) IsDir() bool        { return false }
func (i plannedInfo) Sys() any           { return &Ownership{UID: i.f.UID, GID: i.f.GID} }
