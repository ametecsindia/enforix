//go:build !windows

package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
)

// Call is only available on Windows. For development, ENFX_DEV_URL points
// it at the desktop dev harness (cmd/enforix-desktop on Linux).
func Call(cmd string, args any) (*Response, error) { return CallAs("", cmd, args) }

func CallAs(token, cmd string, args any) (*Response, error) {
	u := os.Getenv("ENFX_DEV_URL")
	if u == "" {
		return nil, errors.New("the ENFORIX service pipe is only available on Windows")
	}
	a, _ := json.Marshal(args)
	b, _ := json.Marshal(Request{Cmd: cmd, Args: a, Token: token})
	res, err := http.Post(u+"/api", "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var r Response
	return &r, json.NewDecoder(res.Body).Decode(&r)
}
