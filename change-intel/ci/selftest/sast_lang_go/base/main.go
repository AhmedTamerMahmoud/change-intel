package main

import (
	"net/http"
	"os/exec"
)

func old(w http.ResponseWriter, r *http.Request) {
	c := exec.Cmd{Args: []string{"sh", "-c", r.URL.Query().Get("old")}} // old vulnerable line
	c.Run()
}
