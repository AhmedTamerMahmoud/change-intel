package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func Users(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: sg-go-sqli
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	// ruleid: sg-go-sqli
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	// ok: sg-go-sqli
	db.Query("SELECT * FROM users WHERE name = $1", name)
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: sg-go-sqli
	db.Query(fmt.Sprintf("SELECT * FROM users LIMIT %d", id))
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: sg-go-command-injection
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	// ok: sg-go-command-injection
	exec.Command("uptime").Run()
}

func Fetch(w http.ResponseWriter, r *http.Request) {
	// ruleid: sg-go-ssrf
	resp, _ := http.Get(r.URL.Query().Get("url"))
	// ok: sg-go-ssrf
	resp2, _ := http.Get("https://api.example.com/health")
	_, _ = resp, resp2
}

func File(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	// ruleid: sg-go-path-traversal
	data, _ := os.ReadFile(filepath.Join("/srv/files", name))
	// ok: sg-go-path-traversal
	data2, _ := os.ReadFile(filepath.Join("/srv/files", filepath.Base(name)))
	w.Write(append(data, data2...))
}

func Go(w http.ResponseWriter, r *http.Request) {
	// ruleid: sg-go-open-redirect
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
	// ok: sg-go-open-redirect
	http.Redirect(w, r, "/home", http.StatusFound)
}

func GinUser(db *sql.DB, c *gin.Context) {
	// ruleid: sg-go-sqli
	db.Query("SELECT * FROM users WHERE name = '" + c.Query("name") + "'")
	// ok: sg-go-sqli
	db.Query("SELECT * FROM users WHERE name = ?", c.Query("name"))
}
