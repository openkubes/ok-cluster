package installerrelease

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits bound what one release may write to disk.
type Limits struct {
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

var DefaultLimits = Limits{MaxFiles: 200000, MaxFileBytes: 2 << 30, MaxTotalBytes: 8 << 30}

// extractLayer unpacks one gzip tar layer into root, which must already exist
// and be empty or contain only earlier layers. It accepts regular files,
// directories and relative symlinks that stay inside root. It refuses
// absolute or parent-escaping names, hard links, device and FIFO entries,
// OCI whiteouts, setuid/setgid/sticky bits, writes through symlinks and any
// path written twice. Modes are reduced to 0755 / 0644.
func extractLayer(r io.Reader, root string, seen map[string]bool, limits Limits, total *int64) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("layer is not gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("layer archive: %w", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := cleanEntryName(h.Name)
		if err != nil {
			return err
		}
		if name == "." {
			if h.Typeflag != tar.TypeDir {
				return fmt.Errorf("archive root entry is not a directory")
			}
			continue
		}
		if seen[name] {
			return fmt.Errorf("archive writes %q twice", name)
		}
		seen[name] = true
		if len(seen) > limits.MaxFiles {
			return fmt.Errorf("archive has more than %d entries", limits.MaxFiles)
		}
		if h.Mode&(04000|02000|01000) != 0 {
			return fmt.Errorf("archive entry %q has setuid, setgid or sticky bits", name)
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := checkParents(root, name); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(target, 0o700); err != nil {
				return fmt.Errorf("create %q: %w", name, err)
			}
		case tar.TypeReg:
			if h.Size < 0 || h.Size > limits.MaxFileBytes {
				return fmt.Errorf("archive entry %q exceeds the file size limit", name)
			}
			*total += h.Size
			if *total > limits.MaxTotalBytes {
				return fmt.Errorf("archive exceeds the total size limit")
			}
			mode := os.FileMode(0o600)
			if h.Mode&0o111 != 0 {
				mode = 0o700
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return fmt.Errorf("create %q: %w", name, err)
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, h.Size+1))
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil || n != h.Size {
				return fmt.Errorf("write %q: incomplete entry", name)
			}
		case tar.TypeSymlink:
			if err := checkSymlink(name, h.Linkname); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return fmt.Errorf("create symlink %q: %w", name, err)
			}
		default:
			return fmt.Errorf("archive entry %q has unsupported type %q (hard links, devices and FIFOs are refused)", name, string(h.Typeflag))
		}
	}
}

func cleanEntryName(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, `\`) {
		return "", fmt.Errorf("archive entry name %q is invalid", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("archive entry %q is absolute", name)
	}
	cleaned := path.Clean(strings.TrimPrefix(name, "./"))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("archive entry %q escapes the release directory", name)
	}
	for _, part := range strings.Split(cleaned, "/") {
		if part == ".." || strings.HasPrefix(part, ".wh.") {
			return "", fmt.Errorf("archive entry %q is not allowed (parent reference or OCI whiteout)", name)
		}
	}
	return cleaned, nil
}

// checkParents refuses to create an entry below a symlink or a non-directory.
func checkParents(root, name string) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	current := root
	for _, part := range strings.Split(dir, "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("archive entry %q has no parent directory entry before it", name)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive entry %q would be written through a non-directory", name)
		}
	}
	return nil
}

// checkSymlink accepts only relative links whose target stays inside the tree.
func checkSymlink(name, link string) error {
	if link == "" || strings.HasPrefix(link, "/") || strings.ContainsRune(link, 0) {
		return fmt.Errorf("symlink %q -> %q must be relative", name, link)
	}
	resolved := path.Clean(path.Join(path.Dir(name), link))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("symlink %q -> %q escapes the release directory", name, link)
	}
	return nil
}
