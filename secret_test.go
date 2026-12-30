package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Secrets survive the JSON round trip byte for byte, whatever they contain.
func TestSecretJSONRoundTrip(t *testing.T) {
	for _, pw := range []string{
		"plain-password", `quote"and\backslash`, "tab\tnew\nline\r", "slash/", "ünïcödé-密码", "emoji 🔐 pair",
		"\x01\x1f control", "",
	} {
		in := request{Op: "login", User: "u", Password: secret(pw)}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out request
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("%q: %v", pw, err)
		}
		if string(out.Password) != pw {
			t.Fatalf("round trip of %q gave %q", pw, out.Password)
		}
	}
	// Escapes other encoders write.
	var s secret
	if err := json.Unmarshal([]byte(`"a\u00e9\ud83d\udd10\/b"`), &s); err != nil || string(s) != "aé🔐/b" {
		t.Fatalf("escapes: %q %v", s, err)
	}
	for _, bad := range []string{`"abc\"`, `"\x"`, `"\u12"`, `"\uzzzz"`, `123`, `"unterminated`} {
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// A secret never prints itself, and wipe zeroes it.
func TestSecretRedactsAndWipes(t *testing.T) {
	req := request{Op: "login", User: "alice", Password: secret("hunter2-hunter2"), Creds: []credential{{"bob", secret("bob-pass-1")}}}
	for _, out := range []string{fmt.Sprint(req.Password), fmt.Sprintf("%v %+v", req, req)} {
		if strings.Contains(out, "hunter2") || strings.Contains(out, "bob-pass") {
			t.Fatalf("printed a password: %s", out)
		}
	}
	pw, cred := req.Password, req.Creds[0].Password
	req.wipe()
	if !bytes.Equal(pw, make([]byte, len(pw))) || !bytes.Equal(cred, make([]byte, len(cred))) {
		t.Fatalf("not wiped: %q %q", pw, cred)
	}
}

func TestReadRequest(t *testing.T) {
	send := func(data string, closeAfter bool) ([]byte, error) {
		a, b := net.Pipe()
		go func() {
			a.Write([]byte(data))
			if closeAfter {
				a.Close()
			}
		}()
		defer b.Close()
		defer a.Close()
		return readRequest(b, make([]byte, 32))
	}
	if got, err := send("{\"op\":\"users\"}\nrest", false); err != nil || string(got) != `{"op":"users"}` {
		t.Fatalf("newline: %q %v", got, err)
	}
	if got, err := send(`{"op":"users"}`, true); err != nil || string(got) != `{"op":"users"}` {
		t.Fatalf("EOF: %q %v", got, err)
	}
	if _, err := send(strings.Repeat("x", 40), false); err == nil {
		t.Fatal("accepted a request larger than the buffer")
	}
}

// New hashes are Argon2id; an edited db can't ask for a huge one.
func TestArgon2Hashes(t *testing.T) {
	u := &User{}
	if err := u.setPassword(secret("argon-pass-1")); err != nil {
		t.Fatal(err)
	}
	if u.KDF != kdfArgon2 || u.Memory != argonMemoryKiB || u.Threads != argonThreads || u.Iterations != argonTime {
		t.Fatalf("new hash: %+v", u)
	}
	if !checkPassword(u, secret("argon-pass-1")) || checkPassword(u, secret("argon-pass-2")) {
		t.Fatal("argon2id check wrong")
	}
	huge := *u
	huge.Memory = 4 * 1024 * 1024 // 4 GiB
	if checkPassword(&huge, secret("argon-pass-1")) {
		t.Fatal("accepted a 4 GiB setting")
	}
}

// A database with a hash from before Argon2id is refused with a message that
// says what to do, not read with every login failing.
func TestLoadDBRefusesOldHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fsprotect.db")
	old := `{"version":1,"users":[{"id":0,"name":"alice","kdf":"pbkdf2-sha256","iterations":600000,"salt":"AAAA","hash":"AAAA","paths":[]}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDB(path, false); err == nil || !strings.Contains(err.Error(), "older fsprotect version") || !strings.Contains(err.Error(), "useradd") {
		t.Fatalf("err = %v", err)
	}
}
