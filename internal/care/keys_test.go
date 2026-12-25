package care

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keys made for this test with ssh-keygen; nobody has their other half.
const (
	edKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
	edKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA"
)

var enrollKey = "EX0:1:203.0.113.10:443:" + strings.Repeat("a", 32) + ":" + strings.Repeat("b", 32)

func TestParseSSHKey(t *testing.T) {
	k, ok := parseSSHKey("  " + edKey + "   anna@muster  ")
	if !ok || k.Name != "anna@muster" || k.kind() != "ED25519" || !strings.HasPrefix(k.fingerprint(), "SHA256:") {
		t.Fatalf("%v %+v", ok, k)
	}
	for name, l := range map[string]string{
		"empty": "", "cut off": edKey[:60], "a private key": "-----BEGIN OPENSSH PRIVATE KEY-----",
		"options": `command="/bin/sh" ` + edKey, "wrong type": strings.Replace(edKey, "ssh-ed25519", "ssh-rsa", 1),
		"dsa": "ssh-dss AAAAB3NzaC1kc3MAAACBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "two lines": edKey + "\n" + edKey2,
	} {
		if k, ok := parseSSHKey(l); ok && name != "two lines" {
			t.Errorf("%s: taken as %+v", name, k)
		} else if ok && strings.Contains(k.line(), "\n") {
			t.Errorf("%s: a second line came along", name)
		}
	}
	if k, _ := parseSSHKey(edKey + " a\x1b[31mb c"); strings.ContainsAny(k.Name, "\x1b ") {
		t.Errorf("name %q", k.Name)
	}
}

func TestKeysComeAndGo(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".ssh/authorized_keys")
	a, _ := parseSSHKey(edKey + " anna")
	b, _ := parseSSHKey(edKey2 + " ben")
	for _, k := range []sshKey{a, b} {
		if added, err := addKey(p, k); !added || err != nil {
			t.Fatal(added, err)
		}
	}
	if added, err := addKey(p, sshKey{Type: a.Type, Blob: a.Blob, Name: "again"}); added || err != nil {
		t.Fatal("the same key twice", err)
	}
	// what somebody wrote by hand stays
	raw, err := os.ReadFile(p)
	must(t, err)
	must(t, os.WriteFile(p, []byte("# by hand\nfrom=\"192.0.2.0/24\" "+string(raw)), 0o600))
	ks, err := technicians(p)
	must(t, err)
	if len(ks) != 2 || ks[0].Name != "anna" {
		t.Fatalf("keys %+v", ks)
	}
	must(t, removeKey(p, a))
	raw, err = os.ReadFile(p)
	must(t, err)
	if string(raw) != "# by hand\n"+b.line()+"\n" {
		t.Fatalf("file %q", raw)
	}
	must(t, removeKey(p, b))
	if ks, _ = technicians(p); len(ks) != 0 {
		t.Fatalf("keys %+v", ks)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestAKeyFileThatIsALink(t *testing.T) {
	d := t.TempDir()
	real, link := filepath.Join(d, "real"), filepath.Join(d, "authorized_keys")
	must(t, os.WriteFile(real, nil, 0o600))
	must(t, os.Symlink(real, link))
	k, _ := parseSSHKey(edKey)
	if _, err := addKey(link, k); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link is gone")
	}
	if ks, _ := technicians(link); len(ks) != 1 {
		t.Fatal("the key is not there")
	}
}

func TestTheStick(t *testing.T) {
	d := t.TempDir()
	must(t, os.WriteFile(filepath.Join(d, "keys.txt"), []byte("\ufeffhello\r\n"+edKey+" anna\r\n"+edKey+" anna\r\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(d, "box.txt"), []byte("my key: \n"+enrollKey+"\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(d, "big.iso"), []byte(strings.Repeat(edKey2+"\n", 1000)), 0o600))
	must(t, os.Mkdir(filepath.Join(d, "sub"), 0o700))
	must(t, os.WriteFile(filepath.Join(d, "sub/k.pub"), []byte(edKey2), 0o600))
	must(t, os.Symlink("/etc/passwd", filepath.Join(d, "link")))
	var f stickFinds
	f.look(d)
	if len(f.SSH) != 1 || f.SSH[0].Name != "anna" {
		t.Fatalf("ssh %+v", f.SSH)
	}
	if len(f.Enroll) != 1 || f.Enroll[0] != enrollKey {
		t.Fatalf("enrollment keys %q", f.Enroll)
	}
}

func TestUSBVolumes(t *testing.T) {
	root := t.TempDir()
	disk := func(name, bus string, parts ...string) {
		dir := filepath.Join(root, "sys/devices", bus, "block", name)
		must(t, os.MkdirAll(dir, 0o700))
		for _, p := range parts {
			must(t, os.MkdirAll(filepath.Join(dir, p), 0o700))
			must(t, os.WriteFile(filepath.Join(dir, p, "partition"), nil, 0o600))
		}
		must(t, os.MkdirAll(filepath.Join(root, "sys/block"), 0o700))
		must(t, os.Symlink(dir, filepath.Join(root, "sys/block", name)))
	}
	disk("nvme0n1", "pci0000:00/nvme", "nvme0n1p1")
	disk("sda", "pci0000:00/usb1/1-1", "sda1", "sda2")
	disk("sdb", "pci0000:00/usb2/2-1")
	disk("sdc", "pci0000:00/usb3/3-1", "sdc1") // the box runs from this one
	must(t, os.MkdirAll(filepath.Join(root, "proc"), 0o700))
	must(t, os.WriteFile(filepath.Join(root, "proc/mounts"), []byte("/dev/sdc1 / ext4 rw 0 0\n"), 0o600))
	if got := strings.Join(usbVolumes(root), " "); got != "/dev/sda1 /dev/sda2 /dev/sdb" {
		t.Fatalf("volumes: %s", got)
	}
}
