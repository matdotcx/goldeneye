// goldeneye-helper serves the Goldeneye page on this computer only, so that a
// browser will let it use hardware keys. It uses the Go standard library and
// nothing else. It serves one file, goldeneye.html, from the folder it is in;
// it reads nothing else, writes nothing, and makes no outgoing connections.
//
// `python3 -m http.server --bind 127.0.0.1 8642` in the same folder, followed
// by opening http://localhost:8642/goldeneye.html, is an equivalent.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

const defaultPort = 8642

// handler serves the page at "/" to requests addressed to localhost:port, and
// nothing else. Requests addressed to this server under any other name are
// refused, which defeats DNS rebinding.
func handler(page []byte, port int) http.Handler {
	want := "localhost:" + strconv.Itoa(port)
	loopback := map[string]bool{"127.0.0.1:" + strconv.Itoa(port): true, "[::1]:" + strconv.Itoa(port): true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// The page carries its own full policy in a meta element; this adds the
		// one directive a meta element cannot express.
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		switch {
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		case loopback[r.Host]:
			// Hardware keys are enrolled for the name "localhost", not an address.
			http.Redirect(w, r, "http://"+want+"/", http.StatusFound)
		case r.Host != want:
			http.Error(w, "forbidden", http.StatusForbidden)
		case r.URL.Path != "/" || r.URL.RawQuery != "":
			http.NotFound(w, r)
		default:
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		}
	})
}

// hasIPv6Loopback reports whether this computer has an IPv6 loopback address
// at all. Not every computer does.
func hasIPv6Loopback() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// listen binds the port on both loopback addresses, or fails. Some browsers
// try the IPv6 loopback first for "localhost". If another program already
// held that address on our port while we served only the IPv4 one, the
// browser could show that program's page under our name, so holding only one
// of the two is never accepted when the computer has both.
func listen(port int) ([]net.Listener, int, error) {
	var last error
	for attempt := 0; attempt < 20; attempt++ {
		l4, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			return nil, 0, err
		}
		chosen := l4.Addr().(*net.TCPAddr).Port
		if !hasIPv6Loopback() {
			return []net.Listener{l4}, chosen, nil
		}
		l6, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(chosen))
		if err == nil {
			return []net.Listener{l4, l6}, chosen, nil
		}
		l4.Close()
		last = fmt.Errorf("port %d is free on 127.0.0.1 but not on [::1]: another program is using it (%v)", chosen, err)
		if port != 0 {
			return nil, 0, last // a fixed port was asked for: the caller decides what to do
		}
	}
	return nil, 0, last
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func main() {
	exe, _ := os.Executable()
	pagePath := flag.String("page", filepath.Join(filepath.Dir(exe), "goldeneye.html"), "the Goldeneye page to serve")
	port := flag.Int("port", defaultPort, "port to listen on (0 picks a free one)")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser")
	flag.Parse()

	page, err := os.ReadFile(*pagePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot read the Goldeneye page: %v\nKeep goldeneye.html in the same folder as this program.\n", err)
		os.Exit(1)
	}
	listeners, actual, err := listen(*port)
	if err != nil && *port != 0 {
		fmt.Fprintf(os.Stderr, "Port %d cannot be used (%v). Choosing another port.\n", *port, err)
		listeners, actual, err = listen(0)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot start: %v\n", err)
		os.Exit(1)
	}
	sum := sha256.Sum256(page)
	url := "http://localhost:" + strconv.Itoa(actual) + "/"
	fmt.Printf("Goldeneye is ready at  %s\n\n", url)
	fmt.Printf("SHA-256 of the page being served (compare with the printed guide):\n  %s\n\n", hex.EncodeToString(sum[:]))
	fmt.Println("Leave this window open while you use Goldeneye. Close it when you have finished.")
	if !*noBrowser {
		openBrowser(url)
	}
	srv := &http.Server{Handler: handler(page, actual), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	errs := make(chan error, len(listeners))
	for _, l := range listeners {
		go func(l net.Listener) { errs <- srv.Serve(l) }(l)
	}
	fmt.Fprintln(os.Stderr, <-errs)
	os.Exit(1)
}
