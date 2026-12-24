package gpumetrics

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// cdiKind is the kind of the CDI spec that NVIDIA's device plugin writes.
const cdiKind = "k8s.device-plugin.nvidia.com/gpu"

// maxDriverFile bounds a driver file; both are a few MiB.
const maxDriverFile = 64 << 20

var nvmlLibrary = regexp.MustCompile(`^libnvidia-ml\.so\.[0-9]+(\.[0-9]+)+$`)

type cdiEdits struct {
	Mounts []struct {
		HostPath      string `json:"hostPath"`
		ContainerPath string `json:"containerPath"`
	} `json:"mounts"`
}

// CopyDriverFiles copies the host's nvidia-smi and NVML library to out, where
// LD_LIBRARY_PATH finds libnvidia-ml.so.1. Distributions keep them in different
// places, so it reads those from the device plugin's CDI spec in cdiDir. Host
// paths are below hostRoot.
func CopyDriverFiles(cdiDir, hostRoot, out string) error {
	specs, err := filepath.Glob(filepath.Join(cdiDir, "*.json"))
	if err != nil {
		return err
	}
	paths := map[string]string{}
	var unread error
	for _, name := range specs {
		data, err := os.ReadFile(name)
		if err != nil {
			// Another tool's spec can be readable only by root.
			unread = errors.Join(unread, err)
			continue
		}
		var spec struct {
			Kind           string   `json:"kind"`
			ContainerEdits cdiEdits `json:"containerEdits"`
			Devices        []struct {
				ContainerEdits cdiEdits `json:"containerEdits"`
			} `json:"devices"`
		}
		// Other CDI specs do not concern this one.
		if json.Unmarshal(data, &spec) != nil || spec.Kind != cdiKind {
			continue
		}
		edits := []cdiEdits{spec.ContainerEdits}
		for _, device := range spec.Devices {
			edits = append(edits, device.ContainerEdits)
		}
		for _, edit := range edits {
			for _, mount := range edit.Mounts {
				switch base := path.Base(mount.ContainerPath); {
				case base == "nvidia-smi":
					paths["nvidia-smi"] = mount.HostPath
				case nvmlLibrary.MatchString(base):
					paths["libnvidia-ml.so.1"] = mount.HostPath
				}
			}
		}
	}
	root, err := os.OpenRoot(hostRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{"libnvidia-ml.so.1", "nvidia-smi"} {
		if paths[name] == "" {
			return errors.Join(fmt.Errorf("the NVIDIA device plugin has not listed the driver's %s yet", name), unread)
		}
		if err := copyFromRoot(root, paths[name], filepath.Join(out, name)); err != nil {
			return fmt.Errorf("copy the driver's %s: %w", name, err)
		}
	}
	return nil
}

// CopySelf copies this program to out, for gpu-encoder-metrics to run in an
// image that has the C library nvidia-smi needs.
func CopySelf(out string) error {
	name, err := os.Executable()
	if err != nil {
		return err
	}
	source, err := os.Open(name)
	if err != nil {
		return err
	}
	defer source.Close()
	return writeExecutable(filepath.Join(out, "livepeer-runtime"), source)
}

// writeExecutable replaces the file of an earlier try, which a restarted
// container finds.
func writeExecutable(target string, source io.Reader) error {
	if err := os.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o555)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, source)
	return errors.Join(err, file.Close())
}

// copyFromRoot copies a regular file by its absolute path on the host. The file
// can be a link, such as Debian's to /etc/alternatives, whose target is a path
// on the host as well.
func copyFromRoot(root *os.Root, name, target string) error {
	for range 10 {
		name = strings.TrimPrefix(path.Clean("/"+name), "/")
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			link, err := root.Readlink(name)
			if err != nil {
				return err
			}
			if !path.IsAbs(link) {
				link = path.Join(path.Dir(name), link)
			}
			name = link
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > maxDriverFile {
			return errors.New("not a driver file")
		}
		source, err := root.Open(name)
		if err != nil {
			return err
		}
		defer source.Close()
		return writeExecutable(target, io.LimitReader(source, maxDriverFile))
	}
	return errors.New("too many links")
}
